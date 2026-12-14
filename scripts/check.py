#!/usr/bin/env python3
"""Checks that keep the standard a standard. Run before every commit; CI runs it too.

1. No repo status in the standard: no status markers, release notes ("fixed in R-051") or "added in" notes.
   Audits are separate documents (templates/audit-report.template.md), kept in the audited repo.
2. Requirement ids are unique, numbered SEC-01..SEC-NN without gaps, and each has a level (MUST/SHOULD/MAY).
3. Every SEC id cited anywhere in the skill exists.
4. Every app-standard id cited as  app `IAM-20`  (or a range, app `EDGE-15..25`) exists in ../app-standard,
   when that folder is present beside this one (a warning otherwise: the app standard is not published).
5. The counts quoted in README.md and index.html match the references.
6. skill/VERSION matches the newest entry in CHANGELOG.md.
7. In the working repo (the one with a public/ folder): the public edition still builds from these files, and
   carries nothing it must not (scripts/public_edition.py). A warning says when the published copy is behind.
"""
from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL = ROOT / "skill"
APP = ROOT.parent / "app-standard" / "skill" / "references"
REQ = re.compile(r"^\*\*(SEC-\d+)(?: (MUST|SHOULD|MAY))?", re.M)
CITE = re.compile(r"\bSEC-(\d+)(?:\.\.(\d+))?")
APP_PREFIXES = "IAM|EDGE|LEGAL|DATA|OPS|OBS|FE|BILL|DOCS|TEST"
APP_CITE = re.compile(rf"app `((?:{APP_PREFIXES})-(?:\*|\d+[a-z]?(?:(?:\.\.|/)\d+)*)|P-\d+(?:\.\.\d+)?)`")
APP_REQ = re.compile(rf"^\*\*((?:{APP_PREFIXES})-\d+[a-z]?)\b|^\| ((?:TEST)-\d+) \|", re.M)
STATUS = [
    (re.compile("[★✓✗]"), "status marker"),
    (re.compile(r"\b(?:fixed|closed|added|shipped|done) (?:in|by) R-\d{3}\b", re.I), "release status"),
    (re.compile(r"\(added in ", re.I), "'added in' note"),
]


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    errors: list[str] = []
    docs = sorted(SKILL.rglob("*.md"))
    for p in docs:
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            for rx, what in STATUS:
                if rx.search(line):
                    errors.append(f"{p.relative_to(ROOT)}:{n}: {what} in the standard: {line.strip()[:90]}")

    refs = sorted((SKILL / "references").glob("*.md"))
    ids, levels = Counter(), Counter()
    for p in refs:
        for m in REQ.finditer(p.read_text(encoding="utf-8")):
            ids[m.group(1)] += 1
            if not m.group(2):
                errors.append(f"{p.relative_to(ROOT)}: {m.group(1)} has no MUST/SHOULD/MAY")
            levels[m.group(2)] += 1
    errors += [f"duplicate requirement id {i} ({c}x)" for i, c in ids.items() if c > 1]
    nums = sorted(int(i[4:]) for i in ids)
    if nums != list(range(1, len(nums) + 1)):
        errors.append(f"SEC ids should run 1..{len(nums)} without gaps; missing {sorted(set(range(1, max(nums) + 1)) - set(nums))}")
    known = set(nums)

    text_files = docs + [ROOT / "README.md"] + sorted((SKILL / "scripts").glob("*.py"))
    for p in text_files:
        t = p.read_text(encoding="utf-8")
        for m in CITE.finditer(t):
            lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
            missing = [n for n in (lo, hi) if n not in known]
            if missing:
                errors.append(f"{p.relative_to(ROOT)}: cites {m.group(0)}, which doesn't exist")

    if APP.exists():
        app_ids = set()
        for p in APP.glob("*.md"):
            for m in APP_REQ.finditer(p.read_text(encoding="utf-8")):
                app_ids.add(m.group(1) or m.group(2))
        principles = (APP / "00-principles.md").read_text(encoding="utf-8")
        app_ids |= set(re.findall(r"\*\*(P-\d+) ", principles))
        for p in docs:
            for m in APP_CITE.finditer(p.read_text(encoding="utf-8")):
                cited = m.group(1)
                if cited.endswith("*"):
                    if not any(i.startswith(cited[:-1]) for i in app_ids):
                        errors.append(f"{p.relative_to(ROOT)}: app `{cited}` matches no app-standard id")
                    continue
                prefix, _, rest = cited.partition("-")
                for num in re.split(r"\.\.|/", rest):
                    target = f"{prefix}-{int(re.match(r'\d+', num).group()):02d}" + (re.sub(r"\d+", "", num) if num[-1:].isalpha() else "")
                    if target not in app_ids:
                        errors.append(f"{p.relative_to(ROOT)}: app `{cited}` cites {target}, not in app-standard")
    else:
        print(f"WARN {APP} not found: app-standard citations not checked (the app standard is not published)")

    must, should, may = levels["MUST"], levels["SHOULD"], levels["MAY"]
    total = must + should + may
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    expect = f"**{total} requirement IDs:** {must} MUST, {should} SHOULD, {may} MAY."
    if expect not in readme:
        errors.append(f"README.md must say: {expect}")
    html = (ROOT / "index.html").read_text(encoding="utf-8")
    for n, label in ((total, "requirement"), (must, "MUST"), (should, "SHOULD")):
        if not re.search(rf'<div class="n"[^>]*>{n}</div><div class="l">[^<]*{label}', html):
            errors.append(f"index.html stat for {label} should be {n}")

    version = (SKILL / "VERSION").read_text(encoding="utf-8").strip()
    top = re.search(r"^## v?(\d+\.\d+\.\d+)", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M)
    if not top or top.group(1) != version:
        errors.append(f"skill/VERSION is {version} but CHANGELOG.md's newest entry is {top.group(1) if top else 'missing'}")

    if (ROOT / "public" / "edition.json").exists():  # the published copy has no public/ folder
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import public_edition
        problems, notes = public_edition.check()
        errors += [f"public edition: {p}" for p in problems]
        for note in notes:
            print(f"WARN public edition: {note}")

    for e in errors:
        print("FAIL", e)
    print(f"{len(refs)} reference files · {total} ids ({must} MUST / {should} SHOULD / {may} MAY) · v{version} · "
          f"{'OK' if not errors else f'{len(errors)} problem(s)'}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
