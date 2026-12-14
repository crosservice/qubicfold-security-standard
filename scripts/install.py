#!/usr/bin/env python3
"""Install the security-standard skill globally, at ~/.claude/skills/security-standard.

    python scripts/install.py              link it to this clone, so `git pull` updates it (default)
    python scripts/install.py --copy       copy it instead (a frozen snapshot)
    python scripts/install.py --uninstall  remove it

On Windows the link is a directory junction, which needs no admin rights or developer mode.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

SKILL = Path(__file__).resolve().parent.parent / "skill"
DEST = Path.home() / ".claude" / "skills" / "security-standard"


def is_link(p: Path) -> bool:
    return p.is_symlink() or (hasattr(p, "is_junction") and p.is_junction())


def remove(p: Path, force: bool) -> None:
    if is_link(p):
        os.rmdir(p) if os.name == "nt" and not p.is_symlink() else p.unlink()
    elif p.exists():
        if not force and not (p / ".installed-copy").exists():
            sys.exit(f"{p} is a real folder this script didn't create. Move it away or pass --force.")
        shutil.rmtree(p)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--copy", action="store_true")
    ap.add_argument("--uninstall", action="store_true")
    ap.add_argument("--force", action="store_true", help="replace an existing folder at the destination")
    args = ap.parse_args()

    if not (SKILL / "SKILL.md").exists():
        sys.exit(f"no skill at {SKILL}")
    remove(DEST, args.force)
    if args.uninstall:
        print(f"removed {DEST}")
        return

    DEST.parent.mkdir(parents=True, exist_ok=True)
    if args.copy:
        shutil.copytree(SKILL, DEST, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (DEST / ".installed-copy").write_text("copied by scripts/install.py\n", encoding="utf-8")
        how = "copied"
    elif os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(DEST), str(SKILL)], check=True, capture_output=True)
        how = "junction"
    else:
        DEST.symlink_to(SKILL, target_is_directory=True)
        how = "symlink"
    version = (DEST / "VERSION").read_text(encoding="utf-8").strip()
    print(f"security-standard v{version} installed at {DEST} ({how} -> {SKILL})")


if __name__ == "__main__":
    main()
