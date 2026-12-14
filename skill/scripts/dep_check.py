#!/usr/bin/env python3
"""Admission check for a new dependency (security standard SEC-34), and a re-check for existing ones (SEC-35).

    python dep_check.py zod react-hook-form@7.54.2
    python dep_check.py --eco pypi httpx requests==2.32.3
    python dep_check.py --json some-package

For each package it asks the public registry (registry.npmjs.org or pypi.org), npm's download counts and OSV.dev:
  BLOCK   the package or version doesn't exist (an assistant may have invented the name: slopsquatting), is
          deprecated or yanked, or the version has a known advisory
  REVIEW  younger than --min-age-days, fewer weekly downloads than --min-downloads, runs install scripts, no linked
          repository, or the version is younger than the release cooldown (--cooldown-hours, EDGE-34)
  OK      none of the above; the human checks in SEC-34 (right package, right publisher, worth it) still apply
When a name is missing or thin, it prints the registry's closest matches, which usually reveal the intended package.

Exit code: 2 if anything is BLOCK, 1 if anything is REVIEW, 0 otherwise. Only package names leave the machine.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Callable
from urllib.parse import quote

UA = "security-standard-dep-check/1.0"
Fetch = Callable[[str, "dict | None"], "dict | None"]  # url, json body (POST) -> parsed JSON, or None on 404


def http_json(url: str, body: dict | None = None) -> dict | None:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, "Accept": "application/json",
                                                          **({"Content-Type": "application/json"} if data else {})})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


@dataclass
class Report:
    eco: str
    name: str
    version: str | None = None
    verdict: str = "OK"
    reasons: list[str] = field(default_factory=list)
    facts: dict = field(default_factory=dict)
    similar: list[str] = field(default_factory=list)

    def flag(self, verdict: str, reason: str) -> None:
        self.reasons.append(f"{verdict}: {reason}")
        if verdict == "BLOCK" or (verdict == "REVIEW" and self.verdict == "OK"):
            self.verdict = verdict


def parse_spec(spec: str, eco: str) -> tuple[str, str | None]:
    if eco == "pypi":
        m = re.match(r"^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:==([^,;\s]+))?$", spec)
        if not m:
            raise SystemExit(f"can't parse {spec!r} (use name or name==version)")
        return m.group(1), m.group(2)
    if spec.startswith("@"):
        scope, _, rest = spec[1:].partition("/")
        name, _, ver = rest.partition("@")
        return f"@{scope}/{name}", ver or None
    name, _, ver = spec.partition("@")
    return name, ver or None


def parse_time(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    try:
        t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def osv(fetch: Fetch, eco: str, name: str, version: str) -> list[str]:
    res = fetch("https://api.osv.dev/v1/query", {"package": {"name": name, "ecosystem": "npm" if eco == "npm" else "PyPI"},
                                                  "version": version}) or {}
    return [v.get("id", "?") + (f" ({v['summary'][:70]})" if v.get("summary") else "") for v in res.get("vulns", [])]


def check_npm(fetch: Fetch, name: str, version: str | None, a: argparse.Namespace, now: dt.datetime) -> Report:
    r = Report("npm", name, version)
    doc = fetch("https://registry.npmjs.org/" + quote(name, safe="@"), None)
    if doc is None or "versions" not in doc:
        r.flag("BLOCK", "no such package on npm (invented name, or a typo of the real one?)")
        r.similar = similar_npm(fetch, name)
        return r
    latest = (doc.get("dist-tags") or {}).get("latest")
    r.version = version = version or latest
    times = doc.get("time") or {}
    meta = (doc.get("versions") or {}).get(version or "")
    if meta is None:
        r.flag("BLOCK", f"version {version} doesn't exist (latest is {latest})")
        return r
    created = parse_time(times.get("created"))
    released = parse_time(times.get(version))
    repo = meta.get("repository") or doc.get("repository") or {}
    repo_url = repo.get("url") if isinstance(repo, dict) else str(repo)
    scripts = {k: v for k, v in (meta.get("scripts") or {}).items() if k in ("preinstall", "install", "postinstall")}
    if meta.get("gypfile") and "install" not in scripts:
        scripts["install"] = "node-gyp rebuild (implicit)"
    dl = fetch("https://api.npmjs.org/downloads/point/last-week/" + quote(name, safe="@/"), None) or {}
    r.facts = {
        "latest": latest, "created": times.get("created"), "version_published": times.get(version),
        "weekly_downloads": dl.get("downloads"), "license": meta.get("license") or doc.get("license"),
        "repository": repo_url, "maintainers": [m.get("name") for m in doc.get("maintainers", [])],
        "install_scripts": scripts, "deprecated": meta.get("deprecated"),
    }
    if meta.get("deprecated"):
        r.flag("BLOCK", f"deprecated: {str(meta['deprecated'])[:120]}")
    common(r, a, now, created, released, repo_url, dl.get("downloads"))
    if scripts:
        r.flag("REVIEW", "runs install scripts " + ", ".join(f"{k}: {v[:60]}" for k, v in scripts.items())
               + " (needs an onlyBuiltDependencies entry with a reason, EDGE-34)")
    for v in osv(fetch, "npm", name, version):
        r.flag("BLOCK", f"known advisory for {version}: {v}")
    if r.verdict != "OK" and (r.facts.get("weekly_downloads") or 0) < a.min_downloads:
        r.similar = similar_npm(fetch, name)
    return r


def check_pypi(fetch: Fetch, name: str, version: str | None, a: argparse.Namespace, now: dt.datetime) -> Report:
    r = Report("pypi", name, version)
    doc = fetch(f"https://pypi.org/pypi/{quote(name)}/json", None)
    if doc is None:
        r.flag("BLOCK", "no such project on PyPI (invented name, or a typo of the real one?)")
        return r
    info = doc.get("info") or {}
    latest = info.get("version")
    r.version = version = version or latest
    releases = doc.get("releases") or {}
    files = releases.get(version or "")
    if files is None:
        r.flag("BLOCK", f"version {version} doesn't exist (latest is {latest})")
        return r
    uploads = [parse_time(f.get("upload_time_iso_8601")) for fs in releases.values() for f in fs]
    uploads = [u for u in uploads if u]
    created = min(uploads) if uploads else None
    released = min((parse_time(f.get("upload_time_iso_8601")) for f in files if f.get("upload_time_iso_8601")), default=None)
    urls = info.get("project_urls") or {}
    repo_url = next((u for k, u in urls.items() if re.search(r"source|repo|code|github|gitlab", k, re.I)), None) or \
        next((u for u in urls.values() if re.search(r"github\.com|gitlab\.com|codeberg\.org", u or "")), None)
    r.facts = {"latest": latest, "created": created.isoformat() if created else None,
               "version_published": released.isoformat() if released else None,
               "license": info.get("license_expression") or info.get("license"), "repository": repo_url,
               "yanked": any(f.get("yanked") for f in files), "sdist_only": bool(files) and all(f.get("packagetype") == "sdist" for f in files)}
    if r.facts["yanked"]:
        r.flag("BLOCK", f"version {version} is yanked")
    common(r, a, now, created, released, repo_url, None)
    if r.facts["sdist_only"]:
        r.flag("REVIEW", "source distribution only: setup code runs at install")
    for v in osv(fetch, "pypi", name, version):
        r.flag("BLOCK", f"known advisory for {version}: {v}")
    return r


def common(r: Report, a: argparse.Namespace, now: dt.datetime, created, released, repo_url, downloads) -> None:
    if created and (now - created).days < a.min_age_days:
        r.flag("REVIEW", f"package first published {(now - created).days} days ago (< {a.min_age_days})")
    if released and (now - released).total_seconds() < a.cooldown_hours * 3600:
        r.flag("REVIEW", f"version published {int((now - released).total_seconds() // 3600)} h ago, inside the {a.cooldown_hours} h cooldown")
    if not repo_url:
        r.flag("REVIEW", "no source repository linked: can't confirm who publishes it")
    if downloads is not None and downloads < a.min_downloads:
        r.flag("REVIEW", f"{downloads} downloads last week (< {a.min_downloads})")


def similar_npm(fetch: Fetch, name: str) -> list[str]:
    try:
        res = fetch("https://registry.npmjs.org/-/v1/search?size=5&text=" + quote(name), None) or {}
    except Exception:
        return []
    return [o["package"]["name"] for o in res.get("objects", []) if o.get("package", {}).get("name") != name]


def run(specs: list[str], a: argparse.Namespace, fetch: Fetch = http_json, now: dt.datetime | None = None) -> list[Report]:
    now = now or dt.datetime.now(dt.timezone.utc)
    out = []
    for spec in specs:
        name, ver = parse_spec(spec, a.eco)
        try:
            out.append((check_npm if a.eco == "npm" else check_pypi)(fetch, name, ver, a, now))
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            rep = Report(a.eco, name, ver)
            rep.flag("REVIEW", f"registry unreachable ({e}); check again before installing")
            out.append(rep)
    return out


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("packages", nargs="+", help="name, name@version (npm) or name==version (pypi)")
    ap.add_argument("--eco", choices=["npm", "pypi"], default="npm")
    ap.add_argument("--min-age-days", type=int, default=90)
    ap.add_argument("--min-downloads", type=int, default=1000)
    ap.add_argument("--cooldown-hours", type=int, default=24)
    ap.add_argument("--json", action="store_true")
    return ap


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    a = parser().parse_args(argv)
    reports = run(a.packages, a)
    if a.json:
        print(json.dumps([asdict(r) for r in reports], indent=2))
    else:
        for r in reports:
            print(f"{r.verdict:<6} {r.eco}:{r.name}@{r.version or '?'}")
            for k, v in r.facts.items():
                if v not in (None, "", [], {}):
                    print(f"         {k}: {v}")
            for reason in r.reasons:
                print(f"       - {reason}")
            if r.similar:
                print(f"       did you mean: {', '.join(r.similar)}")
    return 2 if any(r.verdict == "BLOCK" for r in reports) else 1 if any(r.verdict == "REVIEW" for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
