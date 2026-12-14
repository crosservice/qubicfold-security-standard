#!/usr/bin/env python3
"""Reference the security standard from a repo (optional, per repo).

    python adopt.py <repo> [--surfaces payments,sms,...] [--vendor] [--dry-run]
    python adopt.py <repo> --remove

Writes, in <repo>:
  .security-standard.json              which version/commit is followed, and which optional surfaces it has
  CLAUDE.md                       a marked block telling Claude to use the security-standard skill
  .claude/skills/security-standard/    only with --vendor: a pinned copy of the skill

Never commits. Re-running replaces the block and the pin in place; --remove undoes all three.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

SOURCE = "https://github.com/crosservice/qubicfold-security-standard"
SKILL_DIR = Path(os.path.realpath(__file__)).parent.parent  # realpath: follows the global-install junction
PHASES = {  # optional surfaces: each switches on catalog items that are n/a without it
    "payments": "takes money: client-set prices, webhooks (SEC-08, SEC-16)",
    "sms": "sends SMS or makes calls: pumping controls (SEC-27)",
    "storage": "Supabase, Firebase or object storage buckets (SEC-19)",
    "model": "calls a model or runs model tools (SEC-28)",
    "nextjs": "Next.js frontend: middleware bypass, server actions (SEC-09, SEC-03)",
    "uploads": "accepts files or archives: traversal, zip slip (SEC-22)",
}
CONFIG = ".security-standard.json"
VENDOR = Path(".claude/skills/security-standard")
STAMP = ".vendored-from-security-standard"
BEGIN, END = "<!-- security-standard:begin -->", "<!-- security-standard:end -->"
BLOCK_RE = re.compile(re.escape(BEGIN) + r".*?" + re.escape(END) + r"\n?", re.S)


def version() -> str:
    return (SKILL_DIR / "VERSION").read_text(encoding="utf-8").strip()


def commit() -> str:
    try:
        out = subprocess.run(["git", "-C", str(SKILL_DIR), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, check=True)
        sha = out.stdout.strip()
        dirty = subprocess.run(["git", "-C", str(SKILL_DIR), "status", "--porcelain", "--", "."],
                               capture_output=True, text=True, check=True).stdout.strip()
        return sha + ("-dirty" if dirty else "")
    except (OSError, subprocess.CalledProcessError):
        stamp = SKILL_DIR / STAMP  # running from a vendored copy
        if stamp.exists():
            return json.loads(stamp.read_text(encoding="utf-8")).get("commit", "unknown")
        return "unknown"


def parse_phases(raw: str | None) -> dict[str, bool] | None:
    if raw is None:
        return None
    chosen = {p.strip().lower() for p in raw.split(",") if p.strip()}
    unknown = chosen - PHASES.keys()
    if unknown:
        sys.exit(f"unknown surface(s): {', '.join(sorted(unknown))}. Choose from: {', '.join(PHASES)}")
    return {p: p in chosen for p in PHASES}


def block(cfg: dict) -> str:
    phases = cfg["surfaces"]
    if phases is None:
        scope = "- Optional surfaces: **not decided yet**. Ask before auditing anything in " \
                + ", ".join(PHASES) + "."
    else:
        on = [p for p, v in phases.items() if v] or ["none"]
        off = [p for p, v in phases.items() if not v] or ["none"]
        scope = f"- Optional surfaces present: **{', '.join(on)}**. Absent (their SEC items are n/a): {', '.join(off)}."
    where = ("the vendored copy in `.claude/skills/security-standard/`" if cfg["vendored"]
             else f"the global install (`git clone {SOURCE}` then `python qubicfold-security-standard/scripts/install.py`)")
    return f"""{BEGIN}
## Security standard

This repo follows the security standard **v{cfg['version']}** (`{SOURCE}` @ `{cfg['commit']}`); details in `{CONFIG}`.

- Use the `security-standard` skill for security reviews, CVEs, new dependencies and release gates (the `secure-app` skill says which IDs apply to each component). It comes from {where}.
{scope}
- Cite requirement IDs (`SEC-13`, `SEC-34`, ...) in commits and changelog notes; run `security_scan.py` before committing. If you deviate from a SHOULD, write down why.
- Security audits go in `docs/audits/security-<YYYY-MM-DD>.md`; CVE notes in `docs/security/<CVE-ID>.md`. Propose changes to the standard upstream; never edit it from this repo.
{END}
"""


def write(path: Path, text: str, dry: bool) -> None:
    print(f"  {'would write' if dry else 'wrote'} {path}")
    if not dry:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def remove_vendor(repo: Path, dry: bool) -> None:
    target = repo / VENDOR
    if not target.exists():
        return
    if not (target / STAMP).exists():
        sys.exit(f"refusing to touch {target}: it has no {STAMP}, so it wasn't put there by adopt.py")
    print(f"  {'would remove' if dry else 'removed'} {target}")
    if not dry:
        shutil.rmtree(target)


def adopt(repo: Path, args) -> None:
    cfg_path = repo / CONFIG
    old = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}
    phases = parse_phases(args.surfaces)
    cfg = {
        "standard": "security-standard",
        "source": SOURCE,
        "version": version(),
        "commit": commit(),
        "adopted": old.get("adopted", dt.date.today().isoformat()),
        "updated": dt.date.today().isoformat(),
        "surfaces": phases if phases is not None else old.get("surfaces"),
        "vendored": bool(args.vendor or (old.get("vendored") and not args.no_vendor)),
    }
    target = repo / VENDOR
    if target.exists() and not (target / STAMP).exists() and (cfg["vendored"] or old.get("vendored")):
        sys.exit(f"refusing to touch {target}: it has no {STAMP}, so it wasn't put there by adopt.py")
    write(cfg_path, json.dumps(cfg, indent=2) + "\n", args.dry_run)

    claude = repo / "CLAUDE.md"
    text = claude.read_text(encoding="utf-8") if claude.exists() else f"# {repo.name}\n"
    new_block = block(cfg)
    text = BLOCK_RE.sub(lambda _: new_block, text) if BLOCK_RE.search(text) \
        else text.rstrip("\n") + "\n\n" + new_block
    write(claude, text, args.dry_run)

    if cfg["vendored"]:
        remove_vendor(repo, args.dry_run)
        print(f"  {'would copy' if args.dry_run else 'copied'} skill v{cfg['version']} -> {target}")
        if not args.dry_run:
            shutil.copytree(SKILL_DIR, target, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", STAMP))
            (target / STAMP).write_text(json.dumps({"source": SOURCE, "version": cfg["version"],
                                                    "commit": cfg["commit"]}, indent=2) + "\n",
                                        encoding="utf-8", newline="\n")
    elif old.get("vendored"):
        remove_vendor(repo, args.dry_run)

    print(f"\n{repo.name} now references security-standard v{cfg['version']} ({cfg['commit']}). Nothing was committed.")


def unadopt(repo: Path, dry: bool) -> None:
    claude = repo / "CLAUDE.md"
    if claude.exists():
        text = claude.read_text(encoding="utf-8")
        if BLOCK_RE.search(text):
            write(claude, BLOCK_RE.sub("", text).rstrip("\n") + "\n", dry)
    if (repo / CONFIG).exists():
        print(f"  {'would remove' if dry else 'removed'} {repo / CONFIG}")
        if not dry:
            (repo / CONFIG).unlink()
    if (repo / VENDOR / STAMP).exists():
        remove_vendor(repo, dry)
    elif (repo / VENDOR).exists():
        print(f"  left {repo / VENDOR} alone: adopt.py didn't create it")
    print(f"\n{repo.name} no longer references security-standard. Nothing was committed.")


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # Windows consoles default to cp1252
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo", type=Path)
    ap.add_argument("--surfaces", help="comma list from: " + ", ".join(PHASES) + " ('' = none of them)")
    ap.add_argument("--vendor", action="store_true", help="also copy the skill into .claude/skills/security-standard/")
    ap.add_argument("--no-vendor", action="store_true", help="drop a previously vendored copy")
    ap.add_argument("--remove", action="store_true", help="take the reference out again")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"not a directory: {repo}")
    if (repo / "skill") == SKILL_DIR:
        sys.exit("that's the standard's own repo")
    if (repo / VENDOR).resolve() == SKILL_DIR:
        sys.exit("run adopt.py from the global install or a clone, not from the copy vendored in this repo")
    unadopt(repo, args.dry_run) if args.remove else adopt(repo, args)


if __name__ == "__main__":
    main()
