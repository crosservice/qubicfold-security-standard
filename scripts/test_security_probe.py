#!/usr/bin/env python3
"""Self-test for skill/scripts/security_probe.py against a local throwaway server. Run: python scripts/test_security_probe.py

The server has two personalities: VULNERABLE makes every check fire, HARDENED makes none fire. Nothing leaves 127.0.0.1.
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "skill" / "scripts"))
import security_probe as sp  # noqa: E402

SPEC = {
    "openapi": "3.0.3", "servers": [{"url": "/api"}], "security": [{"bearer": []}],
    "paths": {
        "/v2/health": {"get": {"security": []}},
        "/v2/profile": {"get": {"x-auth": "public"}},
        "/v2/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "schema": {"type": "integer"}}]},
                           "patch": {}},
        "/v2/admin/tenants": {"get": {"x-auth": "admin"}},
    },
}
USER = {"Authorization": "Bearer low-privilege"}
JSON_T = "application/json"

HOME = (b"<html><head><script src=\"/app.js\"></script><script src=\"https://cdn.polyfill.io/v3/p.js\"></script>"
        b"</head><body>home</body></html>")


def handler(vulnerable: bool):
    class H(BaseHTTPRequestHandler):
        server_version = "BaseHTTP/0.6" if vulnerable else "nginx"
        sys_version = "" if not vulnerable else "Python/3"

        def log_message(self, *a):
            pass

        def send(self, status, body=b"", ctype="text/html", headers=None):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            hdrs = dict(headers or {})
            if vulnerable:
                hdrs.setdefault("X-Powered-By", "Express")
                origin = self.headers.get("Origin")
                if origin:
                    hdrs["Access-Control-Allow-Origin"] = origin
                    hdrs["Access-Control-Allow-Credentials"] = "true"
            else:
                hdrs.setdefault("X-Frame-Options", "DENY")
                hdrs.setdefault("Content-Security-Policy", "frame-ancestors 'none'")
                hdrs.setdefault("X-Content-Type-Options", "nosniff")
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self):
            u = urlparse(self.path)
            path, q = u.path, parse_qs(u.query)
            authed = self.headers.get("Authorization") == USER["Authorization"]
            if path == "/api/v2/health":
                return self.send(200, b'{"ok":true}', JSON_T)
            if path == "/api/v2/profile":
                body = b'{"name":"a","passwordHash":"$2b$12$abc"}' if vulnerable else b'{"name":"a","passwordHash":null}'
                return self.send(200, body, JSON_T)
            if path == "/api/v2/users/1":
                return self.send(200, b'{"id":1,"name":"a"}', JSON_T) if vulnerable else self.send(401, b'{"statusCode":401}', JSON_T)
            if path == "/api/v2/admin/tenants":
                if vulnerable and authed:
                    return self.send(200, b'[{"id":1}]', JSON_T)
                return self.send(403 if authed else 401, b'{"statusCode":403}', JSON_T)
            if path == "/api/v1/health" and vulnerable:
                return self.send(200, b'{"ok":true}', JSON_T)
            if path == "/api/docs-json" and vulnerable:
                return self.send(200, json.dumps(SPEC).encode(), JSON_T)
            if path == "/":
                return self.send(200, HOME if vulnerable else HOME.replace(b"https://cdn.polyfill.io/v3/p.js", b"/vendor.js"))
            if path == "/app.js":
                return self.send(200, b"console.log(1)\n//# sourceMappingURL=app.js.map\n", "application/javascript")
            if path == "/app.js.map":
                if vulnerable:
                    return self.send(200, b'{"version":3,"sources":["src/secret.ts"],"mappings":"AAAA"}', "application/json")
                return self.send(404, b"nope")
            if path == "/dashboard":
                if vulnerable and self.headers.get("x-middleware-subrequest"):
                    return self.send(200, b"private dashboard")
                return self.send(307, b"", headers={"Location": "/login"})
            if path == "/login":
                nxt = (q.get("next") or [None])[0]
                if vulnerable and nxt:
                    return self.send(302, b"", headers={"Location": nxt})
                return self.send(200, b"<form>login</form>")
            if vulnerable and path == "/.git/HEAD":
                return self.send(200, b"ref: refs/heads/main\n", "text/plain")
            if vulnerable and path == "/.env":
                return self.send(200, b"DATABASE_URL=postgres://x\nJWT_SECRET=x\n", "text/plain")
            if vulnerable and "%2e%2e" in self.path.lower():
                return self.send(200, b"root:x:0:0:root:/root:/bin/bash\n", "text/plain")
            if path == "/.well-known/security.txt" and not vulnerable:
                return self.send(200, b"Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n", "text/plain")
            if vulnerable and path.startswith("/api/__probe"):
                return self.send(500, b"Error: boom\n    at handler (/srv/app/node_modules/x/index.js:10:5)", "text/plain")
            if vulnerable and path == "/_next/webpack-hmr":
                return self.send(200, b"", "text/event-stream")
            # SPA-style catch-all: 200 with the index for everything else, which the probe must not mistake for a hit
            return self.send(200 if vulnerable else 404, HOME)

        do_HEAD = do_GET

        def do_OPTIONS(self):
            self.send(204)

    return H


class Probe(unittest.TestCase):
    def run_against(self, vulnerable: bool, spec: str | None = None):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler(vulnerable))
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            p = sp.Prober(f"http://127.0.0.1:{srv.server_address[1]}", delay=0, timeout=5)
            findings = p.run(["/dashboard"], max_scripts=3, spec=spec, user_header=USER if spec else None)
        finally:
            srv.shutdown()
            srv.server_close()
        return {(f.level, f.check) for f in findings}, findings, p.count

    def test_vulnerable_server_trips_each_check(self):
        got, findings, count = self.run_against(True)
        for expected in [("FAIL", "framing"), ("FAIL", "dotfile"), ("FAIL", "source-map"), ("FAIL", "banned-script-host"),
                         ("FAIL", "middleware-bypass"), ("FAIL", "open-redirect"), ("FAIL", "path-traversal"),
                         ("FAIL", "cors-reflect"), ("FAIL", "dev-server"), ("WARN", "stack-trace"),
                         ("WARN", "security-txt"), ("WARN", "nosniff"), ("WARN", "powered-by")]:
            self.assertIn(expected, got, f"{expected} should fire")
        dot = sorted(f.target for f in findings if f.check == "dotfile")
        self.assertEqual(dot, ["/.env", "/.git/HEAD"], "the SPA catch-all must not count as a downloaded dotfile")
        self.assertLess(count, 200, "the probe should stay well under 200 requests")

    def test_hardened_server_is_clean(self):
        got, findings, _ = self.run_against(False)
        bad = [f for f in findings if f.level in ("FAIL", "WARN")]
        self.assertEqual(bad, [], f"hardened server produced findings: {bad}")

    def spec_file(self) -> str:
        tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
        json.dump(SPEC, tmp)
        tmp.close()
        self.addCleanup(Path(tmp.name).unlink)
        return tmp.name

    def test_openapi_sweep_on_vulnerable_server(self):
        got, findings, count = self.run_against(True, self.spec_file())
        for expected in [("FAIL", "unauthenticated"), ("FAIL", "function-level"), ("FAIL", "never-return-field"),
                         ("FAIL", "old-version"), ("WARN", "api-docs-public"), ("INFO", "writes-not-swept")]:
            self.assertIn(expected, got, f"{expected} should fire")
        by = {f.check: f for f in findings}
        self.assertEqual(by["unauthenticated"].target, "/api/v2/users/1")
        self.assertIn("passwordHash", by["never-return-field"].message)
        self.assertTrue(by["old-version"].target.endswith("/api/v1/health"))
        self.assertLess(count, 220)

    def test_openapi_sweep_on_hardened_server_is_clean(self):
        got, findings, _ = self.run_against(False, self.spec_file())
        bad = [f for f in findings if f.level in ("FAIL", "WARN")]
        self.assertEqual(bad, [], f"hardened server produced findings: {bad}")
        self.assertIn(("INFO", "writes-not-swept"), got)

    def test_auth_levels_and_path_filling(self):
        P = sp.Prober
        self.assertEqual(P.auth_level(SPEC, {}, {"security": []}), "public")
        self.assertEqual(P.auth_level(SPEC, {}, {}), "user")
        self.assertEqual(P.auth_level({}, {}, {}), "undeclared")
        self.assertEqual(P.auth_level({}, {}, {"security": [{}, {"bearer": []}]}), "public")
        self.assertEqual(P.auth_level(SPEC, {"x-auth": "Admin"}, {}), "admin")
        self.assertEqual(P.fill("/t/{tenantId}/f/{fileUuid}/{slug}", []), "/t/1/f/00000000-0000-4000-8000-000000000000/probe")
        self.assertEqual(P.fill("/x/{k}", [{"name": "k", "in": "path", "example": "a b"}]), "/x/a%20b")
        self.assertEqual(P.spec_prefix({"basePath": "/"}), "")
        self.assertEqual(P.spec_prefix({"servers": [{"url": "https://h.example/api/"}]}), "/api")

    def test_user_header_needs_openapi(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            sp.main(["http://127.0.0.1:9", "--user-header", "Authorization: Bearer x"])

    def test_refuses_non_http(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            sp.main(["ftp://example.com"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
