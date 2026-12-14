#!/usr/bin/env python3
"""Offline self-test for skill/scripts/dep_check.py with canned registry answers. Run: python scripts/test_dep_check.py"""
from __future__ import annotations

import datetime as dt
import sys
import unittest
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "skill" / "scripts"))
import dep_check as dc  # noqa: E402

NOW = dt.datetime(2026, 11, 11, 12, tzinfo=dt.timezone.utc)


def ago(**kw) -> str:
    return (NOW - dt.timedelta(**kw)).isoformat().replace("+00:00", "Z")


def npm_doc(name, version="1.2.3", created_days=900, published_hours=24 * 60, scripts=None, repo=True, deprecated=None):
    meta = {"name": name, "version": version, "license": "MIT", "scripts": scripts or {}}
    if repo:
        meta["repository"] = {"type": "git", "url": f"git+https://github.com/example/{name}.git"}
    if deprecated:
        meta["deprecated"] = deprecated
    return {"name": name, "dist-tags": {"latest": version}, "versions": {version: meta},
            "time": {"created": ago(days=created_days), version: ago(hours=published_hours)},
            "maintainers": [{"name": "someone"}]}


class Registry:
    def __init__(self, docs: dict, downloads: dict, vulns: dict, pypi: dict | None = None):
        self.docs, self.downloads, self.vulns, self.pypi = docs, downloads, vulns, pypi or {}
        self.urls: list[str] = []

    def __call__(self, url: str, body=None):
        self.urls.append(url)
        if url.startswith("https://api.osv.dev"):
            key = (body["package"]["name"], body["version"])
            return {"vulns": [{"id": v, "summary": "test advisory"} for v in self.vulns.get(key, [])]}
        if "/downloads/point/last-week/" in url:
            name = unquote(url.rsplit("/last-week/", 1)[1])
            return {"downloads": self.downloads.get(name, 0)}
        if "/-/v1/search" in url:
            return {"objects": [{"package": {"name": "react-hook-form"}}]}
        if url.startswith("https://pypi.org/pypi/"):
            return self.pypi.get(url.split("/pypi/")[1].split("/")[0])
        name = unquote(url.split("registry.npmjs.org/", 1)[1])
        return self.docs.get(name)


def args(**kw):
    a = dc.parser().parse_args(["x"])
    for k, v in kw.items():
        setattr(a, k, v)
    return a


class DepCheck(unittest.TestCase):
    def setUp(self):
        self.reg = Registry(
            docs={
                "zod": npm_doc("zod", "3.24.1"),
                "@scope/tool": npm_doc("@scope/tool"),
                "brand-new-pkg": npm_doc("brand-new-pkg", created_days=5, published_hours=3),
                "has-postinstall": npm_doc("has-postinstall", scripts={"postinstall": "node install.js"}),
                "old-lib": npm_doc("old-lib", deprecated="use new-lib"),
                "vuln-lib": npm_doc("vuln-lib", "2.0.0"),
                "norepo": npm_doc("norepo", repo=False),
            },
            downloads={"zod": 20_000_000, "@scope/tool": 50_000, "brand-new-pkg": 12, "has-postinstall": 90_000,
                       "old-lib": 70_000, "vuln-lib": 40_000, "norepo": 30_000},
            vulns={("vuln-lib", "2.0.0"): ["GHSA-test-0001"]},
            pypi={"httpx": {"info": {"version": "0.28.1", "license": "BSD-3-Clause",
                                     "project_urls": {"Source": "https://github.com/encode/httpx"}},
                            "releases": {"0.1.0": [{"upload_time_iso_8601": ago(days=2000), "packagetype": "bdist_wheel"}],
                                         "0.28.1": [{"upload_time_iso_8601": ago(days=300), "packagetype": "bdist_wheel"}]}}},
        )

    def one(self, spec, eco="npm"):
        return dc.run([spec], args(eco=eco), fetch=self.reg, now=NOW)[0]

    def test_established_package_is_ok(self):
        r = self.one("zod")
        self.assertEqual(r.verdict, "OK", r.reasons)
        self.assertEqual(r.version, "3.24.1")

    def test_scoped_name_and_version(self):
        self.assertEqual(dc.parse_spec("@scope/tool@1.2.3", "npm"), ("@scope/tool", "1.2.3"))
        self.assertEqual(self.one("@scope/tool@1.2.3").verdict, "OK")
        self.assertTrue(any("%2f" in u.lower() for u in self.reg.urls), "scoped names must be URL-encoded for the registry")

    def test_invented_name_is_blocked_with_suggestions(self):
        r = self.one("react-hook-forms-pro")
        self.assertEqual(r.verdict, "BLOCK")
        self.assertIn("react-hook-form", r.similar)

    def test_missing_version_is_blocked(self):
        self.assertEqual(self.one("zod@9.9.9").verdict, "BLOCK")

    def test_young_unpopular_package_needs_review(self):
        r = self.one("brand-new-pkg")
        self.assertEqual(r.verdict, "REVIEW")
        text = " ".join(r.reasons)
        self.assertIn("first published 5 days ago", text)
        self.assertIn("cooldown", text)
        self.assertIn("downloads", text)

    def test_install_scripts_need_review(self):
        r = self.one("has-postinstall")
        self.assertEqual(r.verdict, "REVIEW")
        self.assertIn("postinstall", " ".join(r.reasons))

    def test_deprecated_and_vulnerable_are_blocked(self):
        self.assertEqual(self.one("old-lib").verdict, "BLOCK")
        r = self.one("vuln-lib@2.0.0")
        self.assertEqual(r.verdict, "BLOCK")
        self.assertIn("GHSA-test-0001", " ".join(r.reasons))

    def test_no_repository_needs_review(self):
        self.assertEqual(self.one("norepo").verdict, "REVIEW")

    def test_pypi(self):
        self.assertEqual(dc.parse_spec("httpx[http2]==0.28.1", "pypi"), ("httpx", "0.28.1"))
        self.assertEqual(self.one("httpx", "pypi").verdict, "OK")
        self.assertEqual(self.one("no-such-thing", "pypi").verdict, "BLOCK")


if __name__ == "__main__":
    unittest.main(verbosity=1)
