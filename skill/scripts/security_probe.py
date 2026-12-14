#!/usr/bin/env python3
"""Read-only black-box probe of a deployed app against the security standard (references/02-attack-catalog.md).

    python security_probe.py https://dev.example.com
    python security_probe.py https://dev.example.com --protected /dashboard --protected /admin/users
    python security_probe.py https://dev.example.com --json
    python security_probe.py https://dev.example.com --openapi /api/docs-json
    python security_probe.py https://dev.example.com --openapi spec.json --user-header "Authorization: Bearer <DEV user>"

RUN IT ONLY AGAINST APPS YOU OWN. It sends GET, HEAD and OPTIONS requests only (about 90 to 140 without --openapi,
paced by --delay), never logs in, never submits a form, and never requests a password reset or an SMS. The only
credential it ever sends is the --user-header you give it, which should belong to a throwaway low-privilege DEV user.
What it checks:

  SEC-17  .git, .env, backups and other dotfiles downloadable (judged by content, not status: SPAs answer 200)
  SEC-18  source maps served for the scripts the home page loads
  SEC-23  framing protection (X-Frame-Options / frame-ancestors) on the home, login and 404 pages
  SEC-24  open redirects through common return-to parameters (payload host: probe.invalid, which can't resolve)
  SEC-09  Next.js middleware bypass via x-middleware-subrequest on protected paths
  SEC-22  path traversal on the root and on nginx alias off-by-slash locations
  SEC-25  cross-origin scripts on the home page (lists them; known-compromised hosts fail)
  SEC-07  stack traces in error pages, dev servers, GraphQL introspection
  SEC-40  /.well-known/security.txt
  SEC-42  JSON responses carrying never-return fields (password hashes, MFA secrets, tokens) with a value
  SEC-07  API documentation (OpenAPI/Swagger JSON or UI) served to anyone (app IAM-40)
  SEC-41  with --openapi: every GET operation called with no credentials (non-public ones must refuse), every
          admin one as --user-header (must refuse), and lower API versions than the spec's (must be gone).
          Auth levels come from x-auth on the operation (public|user|admin|machine), else security / security: [].
          Write operations are listed, never called: sweep them with an integration test.
  app EDGE-16 HSTS, nosniff, version banners;  app EDGE-21 CORS reflecting an arbitrary origin with credentials

Exit code 1 when any FAIL is found. Everything else in the catalog (races, stuffing, pre-hijack, reset poisoning,
enumeration timing, price tampering, SSRF from inside) needs credentials or side effects: run those by hand (SEC-39).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import secrets
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import quote, urljoin, urlparse

UA = "security-standard-probe/1.1 (owner-run)"
PROBE_HOST = "probe.invalid"
BANNED_HOSTS = ("polyfill.io", "bootcss.com", "bootcdn.net", "staticfile.org", "staticfile.net")

DOTFILES = [  # path, regex on body that proves the file really came back, level
    ("/.git/HEAD", r"^(?:ref: refs/|[0-9a-f]{40}\s*$)", "FAIL"),
    ("/.git/config", r"\[core\]", "FAIL"),
    ("/.env", r"(?m)^[A-Z][A-Z0-9_]{2,}=", "FAIL"),
    ("/.env.local", r"(?m)^[A-Z][A-Z0-9_]{2,}=", "FAIL"),
    ("/.env.production", r"(?m)^[A-Z][A-Z0-9_]{2,}=", "FAIL"),
    ("/.env.development", r"(?m)^[A-Z][A-Z0-9_]{2,}=", "FAIL"),
    ("/.npmrc", r"(?m)^(?:registry=|//.*:_authToken)", "FAIL"),
    ("/.aws/credentials", r"aws_access_key_id", "FAIL"),
    ("/.DS_Store", r"^\x00\x00\x00\x01Bud1", "WARN"),
    ("/docker-compose.yml", r"(?m)^services:", "FAIL"),
    ("/backup.sql", r"(?i)(?:create table|insert into|database dump)", "FAIL"),
    ("/dump.sql", r"(?i)(?:create table|insert into|database dump)", "FAIL"),
    ("/db.sqlite", r"^SQLite format 3", "FAIL"),
    ("/package.json", r"\"(?:dependencies|devDependencies)\"\s*:", "WARN"),
    ("/.git/", r"(?i)<title>Index of", "FAIL"),
]
TRAVERSAL = [
    "/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/%2e%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
    "/....//....//....//....//etc/passwd",
    "/static../.env", "/assets../.env", "/public../.env", "/uploads../.env", "/media../.env", "/static../.git/config",
]
TRAVERSAL_SIGNS = r"(?m)root:x:0:0:|\[core\]|^(?:DATABASE_URL|JWT_SECRET|SECRET_KEY|POSTGRES_PASSWORD)="
MIDDLEWARE_VALUES = [
    "middleware", "src/middleware", "pages/_middleware", "proxy", "src/proxy",
    ":".join(["middleware"] * 5), ":".join(["src/middleware"] * 5), ":".join(["proxy"] * 5), ":".join(["src/proxy"] * 5),
]
REDIRECT_PATHS = ["/login", "/logout", "/signin", "/signout", "/auth/login", "/auth/callback", "/api/auth/signout", "/redirect", "/out", "/go"]
REDIRECT_PARAMS = ["next", "redirect", "redirect_uri", "redirectTo", "returnTo", "return_to", "returnUrl", "callbackUrl", "continue", "url", "dest", "to"]
REDIRECT_PAYLOADS = ["//" + PROBE_HOST, "/\\" + PROBE_HOST, "https://" + PROBE_HOST, "/%2F%2F" + PROBE_HOST, "%09//" + PROBE_HOST]
DOC_PATHS = ["/api/docs-json", "/api/docs-yaml", "/api/docs", "/openapi.json", "/swagger.json", "/api/openapi.json",
             "/api/swagger.json", "/v3/api-docs", "/api-docs", "/swagger/v1/swagger.json", "/swagger-ui.html", "/docs"]
SPEC_SIGN = re.compile(rb'"(?:openapi|swagger)"\s*:\s*"\d|^\s*(?:openapi|swagger)\s*:\s*["\']?\d', re.M)
DOC_UI_SIGN = re.compile(rb"swagger-ui|<redoc\b|redoc\.standalone", re.I)
NEVER_RETURN = re.compile(
    r'"((?:hashed_?)?password(?:_?(?:hash|digest|salt))?|passwd|mfa_?secret|totp_?secret|otp_?secret|two_?factor_?secret'
    r'|recovery_?codes|backup_?codes|reset_?(?:password_?)?token|verification_?token|refresh_?token|api_?key_?hash'
    r'|session_?token|private_?key|secret_?key|client_?secret)"\s*:\s*(?!null\b|""|\[\s*\]|false\b)', re.I)
METHODS = ("get", "head", "post", "put", "patch", "delete")
ADMIN_LEVELS = {"admin", "superuser", "platform", "platform-admin", "operator", "staff"}
STACK = r"(?:\bat [\w.<>$]+ \([^)]*\.(?:js|ts|mjs):\d+:\d+\)|Traceback \(most recent call last\)|/node_modules/|PrismaClient\w*Error|SQLSTATE\[|ECONNREFUSED|Exception in thread)"


@dataclass
class Resp:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


@dataclass
class Finding:
    level: str
    sec: str
    check: str
    target: str
    message: str


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Prober:
    def __init__(self, base: str, delay: float = 0.15, timeout: float = 10.0, max_body: int = 524288):
        self.base = base.rstrip("/")
        self.delay, self.timeout, self.max_body = delay, timeout, max_body
        self.opener = urllib.request.build_opener(NoRedirect)
        self.count = 0
        self.findings: list[Finding] = []

    def url(self, path: str) -> str:
        return path if path.startswith(("http://", "https://")) else self.base + path

    def fetch(self, path: str, method: str = "GET", headers: dict[str, str] | None = None) -> Resp:
        if self.count:
            time.sleep(self.delay)
        self.count += 1
        req = urllib.request.Request(self.url(path), method=method, headers={"User-Agent": UA, "Accept": "*/*", **(headers or {})})
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                return Resp(r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(self.max_body))
        except urllib.error.HTTPError as e:
            body = b""
            try:
                body = e.read(self.max_body)
            except Exception:
                pass
            finally:
                e.close()
            return Resp(e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, body)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            return Resp(0, {"x-probe-error": str(e)[:200]})

    def add(self, level: str, sec: str, check: str, target: str, message: str) -> None:
        self.findings.append(Finding(level, sec, check, target, message))

    # ---- checks -------------------------------------------------------------------------------------------------

    def check_home(self) -> Resp:
        home = self.fetch("/")
        if home.status == 0:
            raise SystemExit(f"can't reach {self.base}: {home.headers.get('x-probe-error')}")
        if urlparse(self.base).scheme == "https" and "strict-transport-security" not in home.headers:
            self.add("WARN", "app:EDGE-16", "hsts", "/", "no Strict-Transport-Security header")
        if home.headers.get("x-content-type-options", "").lower() != "nosniff":
            self.add("WARN", "app:EDGE-16", "nosniff", "/", "X-Content-Type-Options: nosniff missing")
        server = home.headers.get("server", "")
        if re.search(r"\d", server):
            self.add("WARN", "app:EDGE-16", "server-version", "/", f"Server header names a version: {server}")
        if "x-powered-by" in home.headers:
            self.add("WARN", "app:EDGE-16", "powered-by", "/", f"X-Powered-By: {home.headers['x-powered-by']}")
        return home

    def check_framing(self, home: Resp) -> None:
        pages = {"/": home, "/__probe_404_" + secrets.token_hex(4): None, "/login": None}
        for path, resp in pages.items():
            r = resp or self.fetch(path)
            if r.status == 0 or (path == "/login" and r.status == 404):
                continue
            if "text/html" not in r.headers.get("content-type", "") and r.status != 404:
                continue
            xfo = r.headers.get("x-frame-options", "").upper()
            csp = r.headers.get("content-security-policy", "")
            fa = re.search(r"frame-ancestors\s+([^;]+)", csp)
            if xfo in {"DENY", "SAMEORIGIN"} or (fa and "*" not in fa.group(1)):
                continue
            self.add("FAIL", "SEC-23", "framing", path, f"HTML response ({r.status}) without X-Frame-Options or CSP frame-ancestors: clickjackable")

    def check_dotfiles(self) -> None:
        for path, sign, level in DOTFILES:
            r = self.fetch(path)
            if r.status == 200 and re.search(sign, r.body[:65536].decode("latin-1")):
                self.add(level, "SEC-17", "dotfile", path, "downloadable" + (": the repo or its secrets are public" if level == "FAIL" else ""))

    def scripts(self, home: Resp) -> list[str]:
        return [urljoin(self.base + "/", m) for m in re.findall(r"<script\b[^>]*\bsrc\s*=\s*[\"']([^\"']+)[\"']", home.text(), re.I)]

    def check_scripts(self, home: Resp, max_scripts: int) -> None:
        host = urlparse(self.base).hostname
        same, cross = [], []
        for s in self.scripts(home):
            (same if urlparse(s).hostname == host else cross).append(s)
        for s in cross:
            h = urlparse(s).hostname or ""
            if any(h == b or h.endswith("." + b) for b in BANNED_HOSTS):
                self.add("FAIL", "SEC-25", "banned-script-host", s, "home page loads a script from a known-compromised host")
            else:
                self.add("INFO", "SEC-25", "cross-origin-script", s, "cross-origin script: confirm it is in the third-party inventory")
        for s in same[:max_scripts]:
            r = self.fetch(s)
            if r.status != 200:
                continue
            target = None
            m = re.search(r"//[#@] sourceMappingURL=(\S+)\s*$", r.text()[-2000:])
            hdr = r.headers.get("sourcemap") or r.headers.get("x-sourcemap")
            if hdr:
                target = urljoin(s, hdr)
            elif m and not m.group(1).startswith("data:"):
                target = urljoin(s, m.group(1))
            elif m:
                self.add("FAIL", "SEC-18", "source-map-inline", s, "script embeds an inline source map")
                continue
            for t in [x for x in (target, s.split("?")[0] + ".map") if x]:
                mr = self.fetch(t)
                if mr.status == 200 and re.search(rb"\"mappings\"\s*:", mr.body[:4096]) and b"\"sources\"" in mr.body[:65536]:
                    self.add("FAIL", "SEC-18", "source-map", t, "source map served: the original source is public")
                    break

    def check_middleware_bypass(self, protected: list[str]) -> None:
        for path in protected:
            base = self.fetch(path)
            if base.status == 404 or base.status == 0:
                continue
            if base.status == 200:
                self.add("INFO", "SEC-09", "middleware-baseline", path, "answers 200 without a session (public, or protected client-side only); bypass test skipped")
                continue
            for v in MIDDLEWARE_VALUES:
                r = self.fetch(path, headers={"x-middleware-subrequest": v})
                if r.status == 200 and r.status != base.status:
                    self.add("FAIL", "SEC-09", "middleware-bypass", path,
                             f"x-middleware-subrequest: {v} turned {base.status} into 200: auth lives only in middleware (CVE-2025-29927 class)")
                    break

    def check_redirects(self) -> None:
        for path in REDIRECT_PATHS:
            base = self.fetch(path)
            if base.status in (0, 404, 405):
                continue
            for payload in REDIRECT_PAYLOADS:
                qs = "&".join(f"{p}={payload if payload.startswith('%') else quote(payload, safe='/:%')}" for p in REDIRECT_PARAMS)
                r = self.fetch(f"{path}?{qs}")
                loc = r.headers.get("location", "")
                meta = re.search(r"<meta[^>]+http-equiv=[\"']?refresh[^>]+" + re.escape(PROBE_HOST), r.text()[:20000], re.I)
                if PROBE_HOST in loc.lower() and urlparse(urljoin(self.base + path, loc)).hostname == PROBE_HOST:
                    self.add("FAIL", "SEC-24", "open-redirect", f"{path}?…={payload}", f"redirects to {loc}")
                    break
                if meta:
                    self.add("FAIL", "SEC-24", "open-redirect-meta", f"{path}?…={payload}", "meta refresh to the payload host")
                    break

    def check_traversal(self) -> None:
        for path in TRAVERSAL:
            r = self.fetch(path)
            if r.status == 200 and re.search(TRAVERSAL_SIGNS, r.body[:65536].decode("latin-1")):
                self.add("FAIL", "SEC-22", "path-traversal", path, "returned file contents from outside the web root")

    def check_never_return(self, path: str, r: Resp) -> None:
        if "json" not in r.headers.get("content-type", "") and r.body[:1].strip() not in (b"{", b"["):
            return
        m = NEVER_RETURN.search(r.text()[:500000])
        if m:
            self.add("FAIL", "SEC-42", "never-return-field", path, f'response ({r.status}) carries "{m.group(1)}" with a value')

    def check_api_docs(self) -> None:
        for path in DOC_PATHS:
            r = self.fetch(path)
            if r.status != 200:
                continue
            html = "text/html" in r.headers.get("content-type", "")
            if (not html and SPEC_SIGN.search(r.body[:4096])) or (html and DOC_UI_SIGN.search(r.body[:65536])):
                self.add("WARN", "SEC-07", "api-docs-public", path,
                         "API documentation answers without credentials (app IAM-40: platform admin only in production)")
                return

    # ---- SEC-41: the OpenAPI sweep ------------------------------------------------------------------------------

    def load_spec(self, src: str) -> dict:
        if src.startswith(("http://", "https://")) or (src.startswith("/") and not Path(src).exists()):
            r = self.fetch(src)
            if r.status != 200:
                raise SystemExit(f"--openapi {src}: HTTP {r.status} (download it with credentials and pass the file)")
            raw = r.body
        else:
            raw = Path(src).read_bytes()
        try:
            spec = json.loads(raw)
        except ValueError:
            raise SystemExit("--openapi needs a JSON OpenAPI or Swagger document (NestJS serves /api/docs-json; convert YAML first)")
        if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
            raise SystemExit("--openapi: no 'paths' object in that document")
        return spec

    @staticmethod
    def spec_prefix(spec: dict) -> str:
        if "basePath" in spec:
            base = str(spec["basePath"]).strip("/")
            return "/" + base if base else ""
        servers = spec.get("servers") or []
        if servers and isinstance(servers[0], dict):
            path = urlparse(servers[0].get("url", "")).path.strip("/")
            return "/" + path if path else ""
        return ""

    @staticmethod
    def auth_level(spec: dict, item: dict, op: dict) -> str:
        x = op.get("x-auth") or item.get("x-auth")
        if x:
            return str(x).strip().lower()
        sec = op["security"] if "security" in op else spec.get("security")
        if sec is None:
            return "undeclared"
        if sec == [] or any(s == {} for s in sec):
            return "public"
        return "user"

    @staticmethod
    def fill(path: str, params: list) -> str:
        by_name = {p.get("name"): p for p in params if isinstance(p, dict) and p.get("in") == "path"}

        def value(m: re.Match) -> str:
            p = by_name.get(m.group(1), {})
            s = p.get("schema") or {}
            for v in (p.get("example"), s.get("example"), (s.get("enum") or [None])[0]):
                if v is not None:
                    return quote(str(v), safe="")
            if s.get("format") == "uuid" or "uuid" in m.group(1).lower():
                return "00000000-0000-4000-8000-000000000000"
            return "1" if s.get("type") in ("integer", "number") or m.group(1).lower().endswith("id") else "probe"
        return re.sub(r"\{([^}/]+)\}", value, path)

    def check_openapi(self, spec: dict, user_header: dict[str, str] | None, max_ops: int) -> None:
        prefix = self.spec_prefix(spec)
        swept, html_hits = 0, 0
        writes: list[str] = []
        undeclared: list[str] = []
        known: set[str] = set()
        samples: list[str] = []
        for raw_path, item in spec["paths"].items():
            if not isinstance(item, dict):
                continue
            full = prefix + "/" + raw_path.lstrip("/")
            known.add(full)
            for method in METHODS:
                op = item.get(method)
                if not isinstance(op, dict):
                    continue
                if method not in ("get", "head"):
                    writes.append(f"{method.upper()} {full}")
                    continue
                if swept >= max_ops:
                    continue
                swept += 1
                level = self.auth_level(spec, item, op)
                url = self.fill(full, (item.get("parameters") or []) + (op.get("parameters") or []))
                if "{" not in full:
                    samples.append(full)
                r = self.fetch(url, method.upper())
                if r.status == 0:
                    continue
                self.check_never_return(url, r)
                ok = 200 <= r.status < 300
                if ok and "text/html" in r.headers.get("content-type", ""):
                    html_hits += 1  # an SPA catch-all or a wrong base path, not this operation
                    continue
                if level == "undeclared":
                    undeclared.append(full)
                    if ok:
                        self.add("WARN", "SEC-41", "undeclared-open", url,
                                 f"answers {r.status} with no credentials and the spec doesn't say it is public")
                elif level != "public" and ok:
                    self.add("FAIL", "SEC-41", "unauthenticated", url, f"{level} operation answers {r.status} with no credentials")
                elif r.status >= 500:
                    self.add("WARN", "SEC-41", "error-before-auth", url, f"answers {r.status} to a caller with no credentials")
                if re.search(STACK, r.text()[:200000]):
                    self.add("WARN", "SEC-07", "stack-trace", url, f"response ({r.status}) shows a stack trace or internal detail")
                if user_header and level in ADMIN_LEVELS:
                    ru = self.fetch(url, method.upper(), headers=user_header)
                    self.check_never_return(url, ru)
                    if 200 <= ru.status < 300 and "text/html" not in ru.headers.get("content-type", ""):
                        self.add("FAIL", "SEC-41", "function-level", url,
                                 f"{level} operation answers {ru.status} to the low-privilege --user-header (API5)")
        if undeclared:
            self.add("WARN", "SEC-41", "undeclared-auth", f"{len(undeclared)} operation(s)",
                     "no x-auth or security, so the inventory doesn't record the auth level; e.g. " + ", ".join(undeclared[:3]))
        if html_hits:
            self.add("INFO", "SEC-41", "html-answer", f"{html_hits} operation(s)",
                     "answered 2xx with HTML: an SPA catch-all or a wrong base path; check the spec's servers/basePath")
        if writes:
            self.add("INFO", "SEC-41", "writes-not-swept", f"{len(writes)} operation(s)",
                     "write methods are never called by this probe: cover them with the SEC-41 integration test")
        if swept >= max_ops:
            self.add("INFO", "SEC-41", "max-ops", str(max_ops), "stopped at --max-ops; raise it to sweep the rest")
        self.check_old_versions(known, samples)

    def check_old_versions(self, known: set[str], samples: list[str]) -> None:
        tried: set[str] = set()
        for path in samples:
            m = re.search(r"/v(\d+)/", path)
            if not m or int(m.group(1)) < 2:
                continue
            for k in range(1, int(m.group(1))):
                old = path[:m.start()] + f"/v{k}/" + path[m.end():]
                if old in known or old in tried or len(tried) >= 6:
                    continue
                tried.add(old)
                r = self.fetch(old)
                if 200 <= r.status < 300 and "text/html" not in r.headers.get("content-type", ""):
                    self.add("FAIL", "SEC-41", "old-version", old,
                             f"an API version the inventory doesn't list answers {r.status}: retire it (404/410) or list and check it")

    def check_cors(self) -> None:
        origin = "https://" + PROBE_HOST
        for path in ("/", "/api", "/api/health", "/api/auth/session", "/api/me"):
            r = self.fetch(path, headers={"Origin": origin})
            if r.status in (0, 404):
                continue
            acao = r.headers.get("access-control-allow-origin", "")
            creds = r.headers.get("access-control-allow-credentials", "").lower() == "true"
            self.check_never_return(path, r)
            if acao == origin and creds:
                self.add("FAIL", "app:EDGE-21", "cors-reflect", path, "reflects any Origin with credentials: any site can read signed-in responses")
            elif acao == origin:
                self.add("WARN", "app:EDGE-21", "cors-reflect", path, "reflects any Origin (no credentials)")

    def check_errors_and_dev(self) -> None:
        for path in ("/__probe_404_" + secrets.token_hex(4), "/api/__probe_" + secrets.token_hex(4)):
            r = self.fetch(path)
            if re.search(STACK, r.text()[:200000]):
                self.add("WARN", "SEC-07", "stack-trace", path, f"error page ({r.status}) shows a stack trace or internal detail")
        r = self.fetch("/_next/webpack-hmr")
        if r.status == 200:
            self.add("FAIL", "SEC-07", "dev-server", "/_next/webpack-hmr", "Next.js dev server is serving users")
        r = self.fetch("/@vite/client")
        if r.status == 200 and b"import" in r.body[:2000]:
            self.add("FAIL", "SEC-07", "dev-server", "/@vite/client", "Vite dev server is serving users")
        for path in ("/graphql", "/api/graphql"):
            r = self.fetch(path + "?query=" + quote("{__schema{queryType{name}}}"))
            if r.status == 200 and b"__schema" in r.body and b"queryType" in r.body and b"errors" not in r.body[:200]:
                self.add("WARN", "SEC-07", "graphql-introspection", path, "GraphQL introspection answers in this environment")

    def check_security_txt(self) -> None:
        r = self.fetch("/.well-known/security.txt")
        t = r.text()
        if r.status != 200 or not re.search(r"(?im)^Contact:\s*\S", t):
            self.add("WARN", "SEC-40", "security-txt", "/.well-known/security.txt", "missing (RFC 9116: Contact and Expires)")
            return
        m = re.search(r"(?im)^Expires:\s*(\S+)", t)
        try:
            exp = dt.datetime.fromisoformat(m.group(1).replace("Z", "+00:00")) if m else None
        except ValueError:
            exp = None
        if exp is None or exp.replace(tzinfo=exp.tzinfo or dt.timezone.utc) < dt.datetime.now(dt.timezone.utc):
            self.add("WARN", "SEC-40", "security-txt", "/.well-known/security.txt", "Expires missing, unparseable or past")

    def run(self, protected: list[str], max_scripts: int = 5, spec: str | None = None,
            user_header: dict[str, str] | None = None, max_ops: int = 300) -> list[Finding]:
        home = self.check_home()
        self.check_framing(home)
        self.check_dotfiles()
        self.check_scripts(home, max_scripts)
        self.check_middleware_bypass(protected)
        self.check_redirects()
        self.check_traversal()
        self.check_cors()
        self.check_errors_and_dev()
        self.check_security_txt()
        self.check_api_docs()
        if spec:
            self.check_openapi(self.load_spec(spec), user_header, max_ops)
        order = {"FAIL": 0, "WARN": 1, "INFO": 2}
        self.findings.sort(key=lambda f: (order[f.level], f.sec))
        return self.findings


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("url", help="base URL of an app you own, e.g. https://dev.example.com")
    ap.add_argument("--protected", action="append", default=None,
                    help="a path that needs a session (repeatable; default /dashboard /admin /account /settings)")
    ap.add_argument("--delay", type=float, default=0.15, help="seconds between requests")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--max-scripts", type=int, default=5)
    ap.add_argument("--openapi", metavar="SPEC",
                    help="OpenAPI/Swagger JSON (a file, a URL, or a path on the target such as /api/docs-json): sweep its GET operations (SEC-41)")
    ap.add_argument("--user-header", metavar="'Name: value'",
                    help="credential of a throwaway low-privilege DEV user; admin operations must refuse it (needs --openapi)")
    ap.add_argument("--max-ops", type=int, default=300, help="most GET operations to sweep")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if urlparse(a.url).scheme not in ("http", "https"):
        ap.error("url must start with http:// or https://")
    user_header = None
    if a.user_header:
        if not a.openapi:
            ap.error("--user-header needs --openapi")
        name, sep, value = a.user_header.partition(":")
        if not sep or not name.strip() or not value.strip():
            ap.error("--user-header must look like 'Authorization: Bearer <token>'")
        user_header = {name.strip(): value.strip()}
    p = Prober(a.url, a.delay, a.timeout)
    findings = p.run(a.protected or ["/dashboard", "/admin", "/account", "/settings"], a.max_scripts,
                     a.openapi, user_header, a.max_ops)
    if a.json:
        print(json.dumps({"base": p.base, "requests": p.count, "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        for f in findings:
            print(f"{f.level:<4} {f.sec:<11} [{f.check}] {f.target}  {f.message}")
        print(f"security_probe: {p.base}: {p.count} requests, "
              f"{sum(f.level == 'FAIL' for f in findings)} FAIL, {sum(f.level == 'WARN' for f in findings)} WARN, "
              f"{sum(f.level == 'INFO' for f in findings)} INFO")
    return 1 if any(f.level == "FAIL" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
