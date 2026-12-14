#!/usr/bin/env python3
"""Self-test for skill/scripts/security_scan.py against throwaway repos. Run: python scripts/test_security_scan.py

Fixtures are made up. Key-shaped strings are assembled at run time so this file never looks like a leaked secret.
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "skill" / "scripts"))
import security_scan as ss  # noqa: E402

LIVE_KEY = "sk_" + "live_" + "Zt8kQ2rN5vX1mB7cJ4hL9wPe"

BAD = {
    "next.config.js": "module.exports = { productionBrowserSourceMaps: true }\n",
    "vite.config.ts": "export default { build: { sourcemap: true } }\n",
    "app/layout.tsx": '<script src="https://cdn.polyfill.io/v3/polyfill.min.js"></script>\n'
                      '<script src="https://cdn.jsdelivr.net/npm/lib@1/x.js"></script>\n',
    "lib/auth.ts": "const s = process.env.JWT_SECRET || 'dev-secret'\n"
                   "jwt.verify(token, s);\n"
                   "const opts = { algorithms: ['HS256', 'none'] }\n",
    "settings.py": "SECRET = os.environ.get('JWT_SECRET', 'changeme')\n",
    ".env.example": "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=\nNEXT_PUBLIC_TURNSTILE_SITE_KEY=\n",
    "components/admin.tsx": "'use client'\nconst k = process.env.SUPABASE_SERVICE_ROLE_KEY\n",
    "scripts/seed.ts": f"const stripe = new Stripe('{LIVE_KEY}')\n",
    "api/reset.ts": "const link = `https://${req.headers.host}/reset?t=${t}`\n",
    "api/login.ts": "return res.redirect(req.query.next)\n",
    "api/files.ts": "res.sendFile(path.join(UPLOADS, req.params.name))\n",
    "api/run.ts": "execSync(`convert ${name} out.png`)\n",
    "api/checkout.ts": "line_items: [{ price_data: { unit_amount: req.body.amount } }]\n",
    "api/user.ts": "await prisma.user.update({ where: { id }, data: req.body })\n",
    "server.ts": "app.use(cors({ origin: true, credentials: true }))\n",
    "firestore.rules": "match /{d=**} { allow read, write: if true; }\n",
    "docker-compose.yml": "services:\n  db:\n    image: postgres:16\n    ports:\n      - \"5432:5432\"\n"
                          "    environment:\n      POSTGRES_HOST_AUTH_METHOD: trust\n"
                          "  redis:\n    ports:\n      - \"127.0.0.1:6379:6379\"\n",
    "Dockerfile": "FROM node:24\nCOPY . /app\n",
    "deploy/nginx.conf": "server {\n  location /static {\n    alias /app/static/;\n  }\n}\n",
    "supabase/migrations/001.sql": "create table public.profiles (id uuid);\ncreate table notes (id uuid);\n"
                                   "alter table notes enable row level security;\n",
    "package-lock.json": '{"packages": {"node_modules/x": {"resolved": "https://evil.example/x-1.0.0.tgz"}}}\n',
    "package.json": '{"dependencies": {"next": "16.4.1"}}\n',
    "middleware.ts": "import { NextResponse } from 'next/server'\nif (!req.cookies.get('session')) {}\n",
    "lib/partner.ts": "const agent = new https.Agent({ rejectUnauthorized: false })\n",
    "sync.py": "requests.get(url, timeout=5, verify=False)\n",
    "api/graphql.ts": "const server = new ApolloServer({ typeDefs, resolvers })\n",
}

GOOD = {
    "next.config.js": "module.exports = { poweredByHeader: false }\n",
    "lib/auth.ts": "const s = requireEnv('JWT_SECRET')\njwt.verify(token, s, { algorithms: ['HS256'] });\n",
    "app/layout.tsx": '<script src="/bundle.js"></script>\n<script src="https://js.stripe.com/v3/"></script>\n'
                      '<script src="https://cdn.example.com/x.js" integrity="sha384-abc" crossorigin="anonymous"></script>\n',
    "api/login.ts": "return res.redirect(safeNext(nextParam))\n",
    "docker-compose.yml": "services:\n  db:\n    ports:\n      - \"127.0.0.1:5432:5432\"\n  web:\n    ports:\n      - \"443:443\"\n",
    "Dockerfile": "FROM node:24\nCOPY . /app\n",
    ".dockerignore": ".git\n.env*\nnode_modules\n",
    "deploy/nginx.conf": "server {\n  location ~ /\\.(?!well-known/) { return 404; }\n  location /static/ {\n    alias /app/static/;\n  }\n}\n",
    "supabase/migrations/001.sql": "create table public.profiles (id uuid);\nalter table public.profiles enable row level security;\n",
    "package-lock.json": '{"packages": {"node_modules/x": {"resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz"}}}\n',
    "package.json": '{"dependencies": {"next": "16.4.1"}}\n',
    "lib/partner.ts": "const agent = new https.Agent({ ca: partnerCa, rejectUnauthorized: true })\n",
    "sync.py": "requests.get(url, timeout=5, verify=CA_BUNDLE)\n",
    "public/.well-known/security.txt": "Contact: mailto:security@example.com\n",
}


def make(files: dict[str, str]) -> tempfile.TemporaryDirectory:
    tmp = tempfile.TemporaryDirectory()
    for rel, text in files.items():
        p = Path(tmp.name) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return tmp


class SecurityScan(unittest.TestCase):
    def codes(self, files):
        with make(files) as d:
            findings, stale = ss.scan(Path(d))
        return {f.code: f for f in findings}, stale

    def test_bad_repo_trips_every_rule(self):
        got, _ = self.codes(BAD)
        expect_fail = ["srcmap-next", "srcmap-bundler", "cdn-banned", "jwt-secret-fallback", "jwt-secret-fallback-py",
                       "jwt-alg-none", "client-env-secret", "service-role-client", "key-literal", "price-from-input",
                       "cors-reflect-credentials", "firebase-open", "datastore-port-public", "pg-trust",
                       "dockerignore-missing", "nginx-alias-slash", "supabase-no-rls", "lockfile-host", "tls-verify-off"]
        expect_warn = ["cdn-no-sri", "jwt-verify-no-alg", "host-header-url", "redirect-from-input", "path-from-input",
                       "shell-template", "price-data", "mass-assignment", "nginx-dotfiles"]
        for c in expect_fail:
            self.assertIn(c, got, f"{c} should fire")
            self.assertEqual(got[c].level, "FAIL", c)
        for c in expect_warn:
            self.assertIn(c, got, f"{c} should fire")
            self.assertEqual(got[c].level, "WARN", c)
        self.assertIn("auth-in-middleware", got)
        self.assertIn("no-security-txt", got)
        self.assertEqual(got["graphql-server"].level, "INFO")
        with make(BAD) as d:
            tls = [f for f in ss.scan(Path(d))[0] if f.code == "tls-verify-off"]
        self.assertEqual(sorted(f.path for f in tls), ["lib/partner.ts", "sync.py"])

    def test_specific_judgements(self):
        got, _ = self.codes(BAD)
        self.assertEqual(got["supabase-no-rls"].message, "table public.profiles never has row level security enabled")
        self.assertIn("5432", got["datastore-port-public"].message)
        with make(BAD) as d:
            findings, _ = ss.scan(Path(d))
        ports = [f for f in findings if f.code == "datastore-port-public"]
        self.assertEqual(len(ports), 1, "the loopback-bound redis port must not be flagged")
        envs = [f for f in findings if f.code == "client-env-secret"]
        self.assertEqual(len(envs), 1, "TURNSTILE_SITE_KEY is public by design and must not be flagged")

    def test_good_repo_is_clean(self):
        got, stale = self.codes(GOOD)
        bad = {c: f for c, f in got.items() if f.level in ("FAIL", "WARN")}
        self.assertEqual(bad, {}, f"clean fixture produced findings: {bad}")
        self.assertIn("vendor-script", got, "Stripe.js should be listed as an INFO vendor script")
        self.assertEqual(stale, [])

    def test_allowlist_and_stale_entries(self):
        files = dict(BAD)
        files[".security-scan-allow.json"] = json.dumps({"entries": [
            {"rule": "cdn-no-sri", "path": "app/*.tsx", "reason": "test fixture: vendor widget pinned by CSP"},
            {"rule": "eval", "path": "nowhere/*.js", "reason": "test fixture: this entry matches nothing"},
        ]})
        got, stale = self.codes(files)
        self.assertNotIn("cdn-no-sri", got)
        self.assertEqual([e["rule"] for e in stale], ["eval"])

    def test_tests_and_placeholders_are_softened(self):
        files = {
            "src/pay.ts": "const k = '" + "sk_" + "live_" + "Q" * 24 + "'\n",
            "src/pay.spec.ts": f"const k = '{LIVE_KEY}'\n",
            "src/ui.tsx": "el.innerHTML = ''\nel.innerHTML = html\n",
            "src/db.ts": "await prisma.$queryRawUnsafe('SELECT 1')\n",
            "src/proxy.js": "headers.host = target.host\n",
        }
        with make(files) as d:
            findings, _ = ss.scan(Path(d))
        by = {(f.path, f.code): f.level for f in findings}
        self.assertEqual(by[("src/pay.ts", "key-literal")], "WARN", "a run of one character is a placeholder")
        self.assertEqual(by[("src/pay.spec.ts", "key-literal")], "WARN", "test files drop one level")
        self.assertEqual([f.line for f in findings if f.code == "inner-html"], [2], "a literal assignment is not a sink")
        self.assertNotIn(("src/db.ts", "sql-unsafe"), by)
        self.assertNotIn(("src/proxy.js", "host-header-url"), by, "setting the header is not reading it")

    def test_allowlist_needs_a_reason(self):
        files = {"a.js": "eval(x)\n", ".security-scan-allow.json": json.dumps({"entries": [{"rule": "eval", "path": "a.js", "reason": ""}]})}
        with make(files) as d, self.assertRaises(SystemExit):
            ss.scan(Path(d))

    def test_exit_codes(self):
        with make(BAD) as d, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ss.main([d, "--json"]), 1)
        with make(GOOD) as d, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(ss.main([d, "--strict", "--json"]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=1)
