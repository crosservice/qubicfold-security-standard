#!/usr/bin/env python3
"""Read-only static security scan of a repo against the security standard (references/01-baseline.md, 02-attack-catalog.md).

    python security_scan.py <repo>            FAIL rows exit 1; WARN rows are for a human to look at
    python security_scan.py <repo> --strict   WARN rows fail too
    python security_scan.py <repo> --json     machine-readable output

It is heuristic: it finds the patterns AI-written code tends to ship (source maps on, CDN scripts without SRI,
JWT secret fallbacks, secrets behind client env prefixes, host-header URLs, open-redirect and path-traversal sinks,
public datastore ports, Supabase tables without RLS, non-registry lockfile URLs, TLS verification turned off, ...). A FAIL is a finding; a WARN
needs a person to confirm; an INFO marks a site that the catalog says to review by hand.

Exceptions go in <repo>/.security-scan-allow.json, each with a reason (P-11); entries that no longer match fail:
    {"entries": [{"rule": "cdn-no-sri", "path": "apps/web/legacy.html", "reason": "vendor widget, pinned via CSP"}]}
`path` is a glob matched against the repo-relative path with forward slashes.

In a git repo it scans tracked and untracked-but-not-ignored files (`git ls-files -co --exclude-standard`), so
node_modules and your local .env are skipped; elsewhere it walks the tree, skipping build and dependency folders.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import urlparse

SKIP_DIRS = {"node_modules", ".git", ".next", "dist", "build", "out", "coverage", ".venv", "venv", "__pycache__",
             ".turbo", ".vercel", "vendor", "target", "bin", "obj", ".godot", ".svelte-kit", ".nuxt", ".output",
             "playwright-report", "test-results", ".pnpm-store", ".cache"}
CODE_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".py", ".html", ".htm",
            ".ejs", ".hbs", ".njk", ".liquid", ".php", ".rb", ".go", ".cs"}
TEXT_EXT = CODE_EXT | {".json", ".yml", ".yaml", ".toml", ".env", ".conf", ".template", ".sql", ".md", ".txt",
                       ".rules", ".sh", ".ps1", ".ini", ".cfg", ".example", ".lock", ".properties", ".xml"}
MAX_BYTES = 2_000_000

BANNED_HOSTS = ("polyfill.io", "bootcss.com", "bootcdn.net", "staticfile.org", "staticfile.net")
# Vendor scripts that must load from the vendor's origin and change without notice, so SRI can't apply.
VENDOR_ORIGIN_SCRIPTS = ("js.stripe.com", "challenges.cloudflare.com", "www.google.com/recaptcha",
                         "www.gstatic.com/recaptcha", "js.hcaptcha.com", "hcaptcha.com")
DATASTORE_PORTS = {3306, 5432, 6379, 6380, 9200, 9300, 11211, 27017, 5984, 5601, 15672, 5672, 8086, 9000, 2375,
                   2376, 8529, 7687, 9042, 8123, 4222}
REGISTRY_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com"}

REQ_SOURCE = r"(?:req\.(?:query|params|body)|request\.(?:query|params|body|args|form|GET|POST)|searchParams\.get\(|query\.get\(|router\.query|ctx\.query|event\.queryStringParameters)"


@dataclass
class Rule:
    code: str
    sec: str
    level: str  # FAIL | WARN | INFO
    pattern: str
    message: str
    exts: frozenset[str] | None = None      # None = any text file
    names: tuple[str, ...] = ()             # filename globs instead of / as well as exts
    also: str | None = None                 # second regex that must match the same line
    unless_file: str | None = None          # skip if the whole file matches this
    multiline: bool = False                 # match against the whole file instead of per line
    flags: int = 0
    skip_line: str | None = None            # a matching line that also matches this is not a finding


def R(*a, **k) -> Rule:
    k.setdefault("exts", None)
    if isinstance(k["exts"], (set, frozenset)):
        k["exts"] = frozenset(k["exts"])
    return Rule(*a, **k)


JSLIKE = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro"}
PY = {".py"}
HTMLISH = {".html", ".htm", ".ejs", ".hbs", ".njk", ".liquid", ".jsx", ".tsx", ".vue", ".svelte", ".astro", ".php"}

RULES: list[Rule] = [
    # SEC-18 source maps
    R("srcmap-next", "SEC-18", "FAIL", r"productionBrowserSourceMaps\s*:\s*true", "Next.js serves browser source maps in production",
      names=("next.config.*",)),
    R("srcmap-bundler", "SEC-18", "FAIL", r"\bsourcemap\s*:\s*true\b", "bundler emits public source maps (use false or 'hidden', upload and delete)",
      names=("vite.config.*", "rollup.config.*", "astro.config.*", "svelte.config.*", "tsup.config.*", "esbuild*.mjs", "esbuild*.js")),
    R("srcmap-webpack", "SEC-18", "WARN", r"devtool\s*:\s*['\"](?:source-map|eval-source-map|inline-source-map|cheap-module-source-map)['\"]",
      "webpack devtool emits a public source map; production should use false or hidden-source-map", names=("webpack*.js", "webpack*.ts")),
    # SEC-25 third-party scripts
    R("cdn-banned", "SEC-25", "FAIL", r"(?:^|[/.@\"'\s(=])(?:[a-z0-9-]+\.)*(?:" + "|".join(re.escape(h) for h in BANNED_HOSTS) + r")\b",
      "known-compromised script host (polyfill.io family)", exts=CODE_EXT | {".json"}, flags=re.I),
    # SEC-10 JWT
    R("jwt-secret-fallback", "SEC-10", "FAIL",
      r"(?i)(?:jwt|auth|session|nextauth|token|signing|env\.|env\[['\"])[a-z_]*secret[a-z_]*['\"]?\]?\s*\)?\s*(?:\|\||\?\?)\s*['\"`][^'\"`]+",
      "JWT/session secret has a hard-coded fallback; boot must fail without it (IAM-02)", exts=JSLIKE),
    R("jwt-secret-fallback-py", "SEC-10", "FAIL",
      r"(?:environ\.get|getenv)\(\s*['\"][A-Z_]*(?:JWT|SECRET)[A-Z_]*['\"]\s*,\s*['\"][^'\"]+['\"]",
      "secret read with a hard-coded default", exts=PY),
    R("jwt-literal-secret", "SEC-10", "FAIL", r"jwt\.sign\([^;\n]*,\s*['\"][^'\"]{1,64}['\"]",
      "jwt.sign with a literal secret", exts=JSLIKE),
    R("jwt-alg-none", "SEC-10", "FAIL", r"algorithms?\s*[:=]\s*\[?[^\]\n]*['\"]none['\"]", "JWT verification accepts alg none",
      exts=JSLIKE | PY, flags=re.I),
    R("jwt-verify-no-alg", "SEC-10", "WARN", r"(?<!this\.)\bjwt\.verify\((?:(?!\balgorithms\b)[^;]){0,400}?\)\s*;",
      "jwt.verify without a pinned algorithms list", exts=JSLIKE, multiline=True, unless_file=r"@nestjs/jwt"),
    # SEC-05 secrets
    R("client-env-secret", "SEC-05", "FAIL",
      r"\b(?:NEXT_PUBLIC|VITE|PUBLIC|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC|GATSBY)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD)[A-Z0-9_]*",
      "a secret-named variable behind a client-exposed prefix ends up in the browser bundle"),
    R("service-role-client", "SEC-05", "FAIL", r"service_role|SERVICE_ROLE", "Supabase service_role referenced in client code",
      exts=JSLIKE, unless_file=None),  # gated to 'use client' files in scan_file
    R("key-literal", "SEC-05", "FAIL",
      r"(?:sk_live_[0-9A-Za-z]{16,}|rk_live_[0-9A-Za-z]{16,}|-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----|"
      r"\bAKIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{50,}|\bxox[baprs]-[A-Za-z0-9-]{10,}|"
      r"\bsk-ant-[A-Za-z0-9_-]{20,}|\bsk-proj-[A-Za-z0-9_-]{20,}|\bwhsec_[A-Za-z0-9]{20,})",
      "key-shaped secret committed to the repo: rotate it, then remove it"),
    R("key-literal-test", "SEC-05", "WARN", r"\bsk_test_[0-9A-Za-z]{16,}", "Stripe test secret key committed to the repo"),
    # SEC-13 host-derived URLs
    R("host-header-url", "SEC-13", "WARN",
      r"(?i)(?:headers\.host\b|headers\[\s*['\"](?:host|x-forwarded-host)['\"]\s*\]|headers\(\)\.get\(\s*['\"](?:host|x-forwarded-host)['\"]|"
      r"\.get\(\s*['\"]x-forwarded-host['\"]|req\.hostname\b|req\.get\(\s*['\"]host['\"]|request\.host_url|request\.url_root|"
      r"get_host\(\)|build_absolute_uri\()",
      "host header read: never use it to build reset, invite, OAuth or email URLs (IAM-20)", exts=CODE_EXT,
      skip_line=r"headers\.host\s*=[^=]"),
    # SEC-24 open redirect
    R("redirect-from-input", "SEC-24", "WARN",
      r"(?:res\.redirect\(|\bredirect\(|NextResponse\.redirect\(|location\.(?:href\s*=|assign\(|replace\()|router\.(?:push|replace)\(|HttpResponseRedirect\()",
      "redirect target taken from request input: allow only same-site relative paths (FE-06)", exts=CODE_EXT, also=REQ_SOURCE),
    # SEC-22 path traversal
    R("path-from-input", "SEC-22", "WARN",
      r"(?:path\.(?:join|resolve)\(|readFile(?:Sync)?\(|createReadStream\(|sendFile\(|res\.download\(|\bopen\(|os\.path\.join\(|\bPath\(|send_file\(|unlink(?:Sync)?\()",
      "filesystem path built from request input: map ids to stored paths, or resolve and check the base", exts=CODE_EXT, also=REQ_SOURCE),
    R("nginx-alias-slash", "SEC-22", "FAIL", r"location\s+(/[^\s{]*[^/\s{])\s*\{[^}]*?\balias\s+[^;]*/\s*;",
      "nginx alias off-by-slash: location without a trailing slash, alias with one, serves the parent directory",
      names=("*.conf", "*.conf.template", "nginx*", "*.nginx"), multiline=True),
    # SEC-06 injection sinks
    R("eval", "SEC-06", "WARN", r"(?<![.\w])eval\(|new Function\(", "eval / new Function", exts=JSLIKE),
    R("shell-template", "SEC-06", "WARN", r"\b(?:exec|execSync)\(\s*`[^`]*\$\{", "shell command built from a template string: use execFile with an argument array",
      exts=JSLIKE),
    R("shell-py", "SEC-06", "WARN", r"(?:subprocess\.\w+\([^)\n]*shell\s*=\s*True|os\.system\(|os\.popen\()", "shell=True / os.system", exts=PY),
    R("inner-html", "SEC-06", "WARN", r"dangerouslySetInnerHTML|\bv-html=|\.innerHTML\s*=|\{@html\s", "raw HTML sink without a sanitizer",
      exts=JSLIKE | {".html"}, unless_file=r"DOMPurify|sanitize-html|sanitizeHtml|isomorphic-dompurify",
      skip_line=r"innerHTML\s*=\s*(?:'[^'$]*'|\"[^\"$]*\"|`[^`$]*`)\s*;?\s*$"),
    R("sql-unsafe", "SEC-06", "WARN", r"\$(?:queryRawUnsafe|executeRawUnsafe)\(|\.(?:query|execute|raw)\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{",
      "SQL built from interpolated strings", exts=JSLIKE, flags=re.I,
      skip_line=r"\$(?:queryRawUnsafe|executeRawUnsafe)\(\s*(?:'[^']*'|\"[^\"]*\")\s*\)"),
    R("sql-fstring", "SEC-06", "WARN", r"\.execute\(\s*f['\"]", "SQL built with an f-string", exts=PY),
    # EDGE-21 / SEC-03 CORS
    R("cors-reflect-credentials", "app:EDGE-21", "FAIL",
      r"origin\s*:\s*(?:true|['\"]\*['\"])[^;]{0,300}?credentials\s*:\s*true|credentials\s*:\s*true[^;]{0,300}?origin\s*:\s*(?:true|['\"]\*['\"])",
      "CORS reflects any origin with credentials", exts=JSLIKE, multiline=True),
    # SEC-16 client-set prices
    R("price-from-input", "SEC-16", "FAIL", r"(?:unit_amount|amount|price)\s*:\s*[^,\n}]*" + REQ_SOURCE,
      "payment amount taken from the request: compute it from the pricing module", exts=JSLIKE | PY),
    R("price-data", "SEC-16", "WARN", r"\bprice_data\b", "inline Stripe price_data: confirm unit_amount comes from the server, not the client",
      exts=JSLIKE | PY),
    # SEC-04 mass assignment
    R("mass-assignment", "SEC-04", "WARN",
      r"\bdata\s*:\s*(?:\{\s*\.\.\.\s*)?(?:req\.body|await\s+req(?:uest)?\.json\(\)|body|input|formData)\s*(?:[,}]|$)",
      "request body written straight into the ORM: use an explicit field allowlist", exts=JSLIKE),
    R("mass-assignment-assign", "SEC-04", "WARN", r"Object\.assign\(\s*\w+\s*,\s*(?:req\.body|body)\s*\)", "Object.assign from the request body",
      exts=JSLIKE),
    # SEC-19 storage
    R("bucket-public", "SEC-19", "WARN", r"createBucket\([^)]{0,200}?public\s*:\s*true", "storage bucket created public", exts=JSLIKE | {".sql"},
      multiline=True),
    R("firebase-open", "SEC-19", "FAIL", r"allow\s+(?:read|write|read,\s*write)\s*(?::|,)\s*if\s+true\s*;", "Firebase rule open to everyone",
      exts={".rules"}, names=("*.rules", "firestore.rules", "storage.rules")),
    R("firebase-authed-only", "SEC-19", "WARN", r"allow\s+[a-z, ]+:\s*if\s+request\.auth\s*!=\s*null\s*;", "Firebase rule checks sign-in only, not ownership",
      names=("*.rules",)),
    # SEC-20 datastores
    R("pg-trust", "SEC-20", "FAIL", r"(?:POSTGRES_HOST_AUTH_METHOD\s*[:=]\s*['\"]?trust|^\s*host\s+\S+\s+\S+\s+\S+\s+trust\b)",
      "Postgres accepts connections without a password", flags=re.M),
    R("redis-no-auth", "SEC-20", "WARN", r"protected-mode\s+no|ALLOW_EMPTY_PASSWORD\s*[:=]\s*['\"]?yes", "datastore auth disabled"),
    # SEC-07 debug surfaces
    R("graphql-introspection", "SEC-07", "WARN", r"\b(?:introspection|playground|graphiql)\s*:\s*true", "GraphQL introspection/playground on (off in production)",
      exts=JSLIKE),
    R("debug-true", "SEC-07", "WARN", r"(?:\.run\([^)\n]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b)", "debug mode on", exts=PY, flags=re.M),
    # SEC-44 trusting the APIs you call
    R("tls-verify-off", "SEC-44", "FAIL",
      r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['\"]?0\b|\bverify\s*=\s*False\b"
      r"|InsecureSkipVerify\s*:\s*true|DangerousAcceptAnyServerCertificateValidator|ServerCertificateValidationCallback\s*=\s*\([^)]*\)\s*=>\s*true",
      "TLS certificate verification turned off: anyone on the network path can answer as the API",
      exts=CODE_EXT | {".env", ".example", ".yml", ".yaml", ".json"}),
    # INFO: sites the catalog says to review by hand
    R("sms-send-site", "SEC-27", "INFO", r"\.messages\.create\(|verify\.v2\.services|\.verifications\.create\(|sns\.publish\(|PhoneNumber\s*:",
      "SMS/voice send site: confirm the SEC-27 controls", exts=JSLIKE | PY, unless_file=None),
    R("llm-call-site", "SEC-28", "INFO",
      r"from\s+['\"](?:@anthropic-ai/sdk|openai|@ai-sdk/[\w-]+|ai|langchain[\w/-]*|@langchain/[\w-]+)['\"]|^\s*(?:import|from)\s+(?:anthropic|openai|langchain)\b",
      "model call site: confirm the SEC-28 controls (tools as caller, output encoding, caps)", exts=JSLIKE | PY, flags=re.M),
    R("graphql-server", "SEC-43", "INFO",
      r"new ApolloServer\(|GraphQLModule\.forRoot|createYoga\(|graphqlHTTP\(|createHandler\(\s*\{\s*schema|strawberry\.Schema\(|graphene\.Schema\(",
      "GraphQL server: confirm depth, cost, alias and batch limits (SEC-43) and field-level authorization (SEC-42)",
      exts=JSLIKE | PY),
]

SMS_FILE = re.compile(r"twilio|vonage|messagebird|plivo|sinch|@aws-sdk/client-sns|telnyx", re.I)


@dataclass
class Finding:
    level: str
    sec: str
    code: str
    path: str
    line: int
    message: str
    excerpt: str = ""


def list_files(repo: Path) -> list[Path]:
    try:
        out = subprocess.run(["git", "-C", str(repo), "ls-files", "-co", "--exclude-standard", "-z"],
                             capture_output=True, check=True)
        files = [repo / p for p in out.stdout.decode("utf-8", "replace").split("\0") if p]
        return [f for f in files if f.is_file() and not (set(f.relative_to(repo).parts[:-1]) & {"node_modules"})]
    except (OSError, subprocess.CalledProcessError):
        pass
    found = []
    for root, dirs, names in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        found += [Path(root) / n for n in names]
    return found


def is_text_candidate(p: Path) -> bool:
    name = p.name.lower()
    return (p.suffix.lower() in TEXT_EXT or name.startswith(".env") or name.startswith("dockerfile")
            or name in {".npmrc", ".dockerignore", "pg_hba.conf"} or "nginx" in name or name.endswith(".rules"))


def rule_applies(rule: Rule, p: Path) -> bool:
    if rule.names and any(fnmatch.fnmatch(p.name, g) for g in rule.names):
        return True
    if rule.exts is None:
        return not rule.names
    return p.suffix.lower() in rule.exts


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_file(rel: str, p: Path, text: str) -> list[Finding]:
    out: list[Finding] = []
    lines = text.splitlines()
    is_client = bool(re.search(r"^\s*['\"]use client['\"]", text, re.M)) or p.suffix.lower() in {".html", ".htm"} \
        or "/public/" in "/" + rel
    for rule in RULES:
        if not rule_applies(rule, p):
            continue
        if rule.code == "service-role-client" and not is_client:
            continue
        if rule.code == "sms-send-site" and not SMS_FILE.search(text):
            continue
        if rule.unless_file and re.search(rule.unless_file, text):
            continue
        rx = re.compile(rule.pattern, rule.flags | (re.S if rule.multiline else 0))
        if rule.multiline:
            for m in rx.finditer(text):
                n = line_of(text, m.start())
                out.append(Finding(rule.level, rule.sec, rule.code, rel, n, rule.message, lines[n - 1].strip()[:120]))
            continue
        also = re.compile(rule.also) if rule.also else None
        skip = re.compile(rule.skip_line) if rule.skip_line else None
        for i, line in enumerate(lines, 1):
            if rx.search(line) and (also is None or also.search(line)) and not (skip and skip.search(line)):
                out.append(Finding(rule.level, rule.sec, rule.code, rel, i, rule.message, line.strip()[:120]))
    if p.suffix.lower() in HTMLISH:
        out += scan_scripts(rel, text)
    if p.name.lower() in {"middleware.ts", "middleware.js", "proxy.ts", "proxy.js"} and re.search(r"cookies|session|token|auth", text, re.I) \
            and re.search(r"next/server", text):
        out.append(Finding("INFO", "SEC-09", "auth-in-middleware", rel, 1,
                           "auth checked in Next.js middleware/proxy: confirm every page, route handler and server action checks the session too"))
    return out


SCRIPT_TAG = re.compile(r"<[Ss]cript\b[^>]*?\bsrc\s*=\s*[\"'](https?:)?//([^\"']+)[\"'][^>]*>", re.S)


def scan_scripts(rel: str, text: str) -> list[Finding]:
    out = []
    for m in SCRIPT_TAG.finditer(text):
        url = m.group(2)
        if any(url.startswith(v) for v in VENDOR_ORIGIN_SCRIPTS):
            out.append(Finding("INFO", "SEC-25", "vendor-script", rel, line_of(text, m.start()),
                               "vendor-origin script: keep it in the third-party inventory with its CSP hosts", url[:100]))
        elif "integrity=" not in m.group(0):
            out.append(Finding("WARN", "SEC-25", "cdn-no-sri", rel, line_of(text, m.start()),
                               "cross-origin script without integrity=: bundle it, self-host it, or add SRI", url[:100]))
    return out


def scan_dockerfiles(repo: Path, files: list[Path]) -> list[Finding]:
    out = []
    for p in files:
        if not p.name.lower().startswith("dockerfile") or p.name.lower().endswith((".md", ".txt")):
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"^\s*(?:COPY|ADD)\s+(?:--\S+\s+)*\.\s+\S+", text, re.M | re.I)
        if not m:
            continue
        ignore = next((d / ".dockerignore" for d in (p.parent, repo) if (d / ".dockerignore").exists()), None)
        rel = p.relative_to(repo).as_posix()
        n = line_of(text, m.start())
        if ignore is None:
            out.append(Finding("FAIL", "SEC-17", "dockerignore-missing", rel, n, "COPY . with no .dockerignore: .git and .env go into the image"))
            continue
        lines = [l.strip() for l in ignore.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip() and not l.startswith("#")]
        if lines and lines[0] in {"*", "**", "**/*"}:
            continue  # allowlist style
        has_git = any(re.fullmatch(r"(?:\*\*/)?\.git/?\*{0,2}", l) for l in lines)
        has_env = any(re.fullmatch(r"(?:\*\*/)?\.env(?:\*|\.\*)?", l) for l in lines)
        if not (has_git and has_env):
            out.append(Finding("FAIL", "SEC-17", "dockerignore-incomplete", ignore.relative_to(repo).as_posix(), 1,
                               ".dockerignore must exclude " + " and ".join(x for x, ok in ((".git", has_git), (".env*", has_env)) if not ok)))
    return out


def scan_nginx(repo: Path, files: list[Path]) -> list[Finding]:
    out = []
    for p in files:
        n = p.name.lower()
        if not (n.endswith((".conf", ".conf.template", ".nginx")) or n.startswith("nginx")):
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        if not re.search(r"\bserver\s*\{", text) or not re.search(r"\blocation\b", text):
            continue
        if not re.search(r"location\s+~\*?\s+[\"']?(?:\^)?/?\\\.", text) and not re.search(r"location\s+~\*?\s+[\"']?/\\\.", text):
            out.append(Finding("WARN", "SEC-17", "nginx-dotfiles", p.relative_to(repo).as_posix(), 1,
                               "no dotfile deny rule: add location ~ /\\.(?!well-known/) { return 404; }"))
    return out


def scan_compose(repo: Path, files: list[Path]) -> list[Finding]:
    out = []
    port_line = re.compile(r"^\s*-\s*[\"']?(?:(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]*\]|localhost):)?(?:(\d+)(?:-\d+)?:)?(\d+)(?:/(?:tcp|udp))?[\"']?\s*(?:#.*)?$")
    for p in files:
        if not re.fullmatch(r"(?:docker-)?compose[\w.-]*\.ya?ml", p.name.lower()):
            continue
        in_ports = False
        indent = 0
        for i, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            s = line.lstrip()
            if re.match(r"ports\s*:", s):
                in_ports, indent = True, len(line) - len(s)
                continue
            if in_ports and s and not s.startswith("-") and len(line) - len(s) <= indent:
                in_ports = False
            if not in_ports:
                continue
            m = port_line.match(line)
            if not m:
                continue
            host_ip, container = m.group(1), int(m.group(3))
            if container in DATASTORE_PORTS and (host_ip is None or host_ip in {"0.0.0.0", "[::]"}):
                out.append(Finding("FAIL", "SEC-20", "datastore-port-public", p.relative_to(repo).as_posix(), i,
                                   f"datastore port {container} published on all interfaces (Docker bypasses UFW): bind 127.0.0.1 or drop it",
                                   line.strip()))
    return out


def scan_supabase(repo: Path, files: list[Path]) -> list[Finding]:
    sql = [p for p in files if p.suffix.lower() == ".sql" and "supabase" in p.relative_to(repo).as_posix().lower()]
    if not sql:
        return []
    created: dict[str, tuple[str, int]] = {}
    rls: set[str] = set()
    for p in sorted(sql):
        text = p.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"create\s+table\s+(?:if\s+not\s+exists\s+)?((?:\"?\w+\"?\.)?\"?\w+\"?)", text, re.I):
            name = m.group(1).replace('"', "").lower()
            schema, _, table = name.rpartition(".")
            if schema in ("", "public"):
                created.setdefault(table, (p.relative_to(repo).as_posix(), line_of(text, m.start())))
        for m in re.finditer(r"alter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?((?:\"?\w+\"?\.)?\"?\w+\"?)\s+enable\s+row\s+level\s+security", text, re.I):
            rls.add(m.group(1).replace('"', "").lower().rpartition(".")[2])
    return [Finding("FAIL", "SEC-19", "supabase-no-rls", path, line, f"table public.{t} never has row level security enabled")
            for t, (path, line) in sorted(created.items()) if t not in rls]


def scan_lockfiles(repo: Path, files: list[Path]) -> list[Finding]:
    out = []
    allowed = set(REGISTRY_HOSTS)
    for p in files:
        if p.name == ".npmrc":
            for m in re.finditer(r"^\s*(?:@[\w-]+:)?registry\s*=\s*(\S+)", p.read_text(encoding="utf-8", errors="replace"), re.M):
                allowed.add(urlparse(m.group(1)).hostname or "")
    for p in files:
        name = p.name
        if name not in {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"}:
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        rel = p.relative_to(repo).as_posix()
        pat = {"pnpm-lock.yaml": r"tarball:\s*['\"]?(\S+?)['\"]?[,}\s]", "yarn.lock": r"resolved\s+\"([^\"]+)\""}.get(name, r"\"resolved\"\s*:\s*\"([^\"]+)\"")
        for m in re.finditer(pat, text):
            url = m.group(1)
            host = urlparse(url).hostname
            if url.startswith(("git+", "git:", "github:")) or host in {"codeload.github.com", "github.com"}:
                out.append(Finding("WARN", "SEC-36", "lockfile-git", rel, line_of(text, m.start()), "dependency fetched from git, not the registry", url[:120]))
            elif host and host not in allowed:
                out.append(Finding("FAIL", "SEC-36", "lockfile-host", rel, line_of(text, m.start()), f"lockfile fetches from {host}, not the registry", url[:120]))
        if name == "pnpm-lock.yaml":
            for m in re.finditer(r"resolution:\s*\{[^}]*\b(?:repo|commit):", text):
                out.append(Finding("WARN", "SEC-36", "lockfile-git", rel, line_of(text, m.start()), "dependency resolved from a git repo"))
    return out


def scan_security_txt(repo: Path, files: list[Path]) -> list[Finding]:
    rels = [p.relative_to(repo).as_posix() for p in files]
    web = any(p.name == "package.json" and re.search(r"\"(?:next|vite|astro|nuxt|@sveltejs/kit|react-scripts)\"",
                                                      p.read_text(encoding="utf-8", errors="replace")) for p in files)
    if web and not any(r.endswith("security.txt") or "well-known/security" in r for r in rels):
        return [Finding("INFO", "SEC-40", "no-security-txt", ".", 0, "no /.well-known/security.txt found in the repo (RFC 9116)")]
    return []


TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|__fixtures__|fixtures|e2e|\.semgrep)/|\.(?:spec|test|e2e)\.[a-z]+$", re.I)
PLACEHOLDER = re.compile(r"(?i)test|example|fake|dummy|sample|placeholder|not-?an?-|xxxx|0000|1234|abcdefgh|(.)\1{7,}")
KEY_RX = re.compile(next(r.pattern for r in RULES if r.code == "key-literal"))
DOWN = {"FAIL": "WARN", "WARN": "INFO", "INFO": "INFO"}


def soften(f: Finding) -> Finding:
    """Test and fixture files hold deliberate bad examples, and placeholder keys aren't keys: both drop one level."""
    if f.code == "key-literal" and f.level == "FAIL":
        m = KEY_RX.search(f.excerpt)
        if m and PLACEHOLDER.search(m.group(0)[6:]):
            f.level, f.message = "WARN", "key-shaped string that looks like a placeholder: confirm it was never a real key"
    if TEST_PATH.search(f.path) and f.level != "INFO":
        f.level, f.message = DOWN[f.level], f.message + " (test/fixture file)"
    return f


def load_allow(repo: Path) -> list[dict]:
    f = repo / ".security-scan-allow.json"
    if not f.exists():
        return []
    entries = json.loads(f.read_text(encoding="utf-8")).get("entries", [])
    for e in entries:
        if len(str(e.get("reason", "")).strip()) < 10:
            raise SystemExit(f".security-scan-allow.json: entry {e} needs a reason of at least 10 characters (P-11)")
    return entries


def scan(repo: Path) -> tuple[list[Finding], list[dict]]:
    repo = repo.resolve()
    files = [p for p in list_files(repo) if is_text_candidate(p)]
    findings: list[Finding] = []
    for p in files:
        try:
            if p.stat().st_size > MAX_BYTES:
                continue
            raw = p.read_bytes()
        except OSError:
            continue
        if b"\0" in raw[:4096] or p.name in {"package-lock.json", "pnpm-lock.yaml", "yarn.lock"}:
            continue
        rel = p.relative_to(repo).as_posix()
        if rel == ".security-scan-allow.json":
            continue
        findings += [soften(f) for f in scan_file(rel, p, raw.decode("utf-8", errors="replace"))]
    for extra in (scan_dockerfiles, scan_nginx, scan_compose, scan_supabase, scan_lockfiles, scan_security_txt):
        findings += extra(repo, files)

    allow = load_allow(repo)
    used = [False] * len(allow)
    kept = []
    for f in findings:
        hit = next((i for i, e in enumerate(allow) if e.get("rule") == f.code and fnmatch.fnmatch(f.path, e.get("path", ""))), None)
        if hit is None:
            kept.append(f)
        else:
            used[hit] = True
    stale = [e for e, u in zip(allow, used) if not u]
    order = {"FAIL": 0, "WARN": 1, "INFO": 2}
    kept.sort(key=lambda f: (order[f.level], f.sec, f.path, f.line))
    return kept, stale


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo", type=Path)
    ap.add_argument("--strict", action="store_true", help="WARN rows fail too")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--no-info", action="store_true", help="hide INFO rows")
    a = ap.parse_args(argv)
    if not a.repo.is_dir():
        ap.error(f"{a.repo} is not a directory")
    findings, stale = scan(a.repo)
    if a.no_info:
        findings = [f for f in findings if f.level != "INFO"]
    fails = sum(f.level == "FAIL" for f in findings) + len(stale)
    warns = sum(f.level == "WARN" for f in findings)
    if a.json:
        print(json.dumps({"findings": [asdict(f) for f in findings], "stale_allow": stale}, indent=2))
    else:
        for f in findings:
            where = f"{f.path}:{f.line}" if f.line else f.path
            print(f"{f.level:<4} {f.sec:<11} [{f.code}] {where}  {f.message}" + (f"\n          {f.excerpt}" if f.excerpt else ""))
        for e in stale:
            print(f"FAIL P-11    [stale-allow] .security-scan-allow.json  entry no longer matches anything: {e.get('rule')} {e.get('path')}")
        print(f"security_scan: {fails} FAIL, {warns} WARN, {sum(f.level == 'INFO' for f in findings)} INFO")
    return 1 if fails or (a.strict and warns) else 0


if __name__ == "__main__":
    sys.exit(main())
