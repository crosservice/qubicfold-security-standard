# Security Standard

A security standard for small teams that ship software quickly with AI help, packaged as a Claude Code skill. It
covers everything a stranger can reach: web apps, game servers, sites, desktop tools, plugins, and the development
loop itself. Every requirement has a stable ID, a MUST/SHOULD/MAY level, the public incident that shows the attack is
real, and a verification that **is the attack**, run against DEV.

**Standard ≠ audit.** Audits live in the audited repo (`docs/audits/security-<date>.md`), never here.

Open `index.html` for the one-page summary.

## About this edition

Published by Qubicfold. This is the published copy of a standard that is maintained in a private working repository
and copied here at each version. It is a working standard, not a certification: meeting it does not make a system
secure, and it says nothing about how any particular system measures up.

It was written beside two companions that are **not published**:

- an **app standard** (how to build a multi-tenant web app). It owns mechanisms; this standard owns attacks and
  processes, and cites the app standard's IDs as ``app `IAM-20` ``.
- a **`secure-app` bridge** skill, which says which `SEC` IDs apply to which kind of component (a web app, a game
  server, a static site, a desktop tool) and where the two standards overlap. A game standard and a hybrid standard
  are mentioned in the same way.

Each `SEC` item states its own rule in full, so the standard can be read and met without the companions. A citation
only names the mechanism an item leans on. The prefixes:

| Prefix | The app standard's chapter |
|---|---|
| `P` | principles |
| `IAM` | identity and access: login, sessions, MFA, SSO, invitations, roles |
| `EDGE` | edge and abuse: bot checks, rate limits, headers and CSP, outbound fetches, input validation, version floors |
| `LEGAL` | consent, terms, privacy, retention |
| `DATA` | tenancy, row-level security, encryption, secrets |
| `OPS` | deploys, releases, backups, CI |
| `OBS` | logging, monitoring, health |
| `FE` | frontend |
| `BILL` | billing and signup |
| `DOCS` | docs and transactional email |
| `TEST` | tests and guardrails |

Without the bridge, decide for each component which items don't apply, and record them as `n/a` with the reason.

```
qubicfold-security-standard/
├── index.html                  one-page summary (open in a browser)
├── CHANGELOG.md
├── docs/review.md              monthly and quarterly review of the catalog, lists and tools
├── skill/                      THE STANDARD: installed as ~/.claude/skills/security-standard
│   ├── SKILL.md                modes: review/audit · code · advisory · new dependency · reference
│   ├── VERSION
│   ├── references/             00-principles, 01-baseline, 02-attack-catalog, 03-cve-research,
│   │                           04-dependencies, 05-proving, 06-security-gate, 07-api
│   ├── templates/              security audit, CVE note, security.txt, scanner allowlist
│   └── scripts/
│       ├── security_scan.py    static scan for the catalog's patterns (local gate + CI)
│       ├── security_probe.py   read-only black-box probe of a deployed app you own
│       ├── dep_check.py        admission check for a new npm or PyPI dependency
│       └── adopt.py            optional per-repo reference
└── scripts/
    ├── install.py              global install (junction / symlink / --copy)
    ├── check.py                keeps the standard a standard (CI)
    └── test_*.py               self-tests (CI; the probe test uses a local throwaway server)
```

**44 requirement IDs:** 41 MUST, 3 SHOULD, 0 MAY.

## Install (once per machine)

```powershell
git clone https://github.com/crosservice/qubicfold-security-standard
python qubicfold-security-standard/scripts/install.py
```

The tools need Python 3.12 or newer and nothing else.

## Use the tools

```powershell
python "$HOME\.claude\skills\security-standard\scripts\security_scan.py" C:\path\to\repo     # static scan; FAIL rows exit 1
python "$HOME\.claude\skills\security-standard\scripts\security_probe.py" https://dev.example  # deployed app you own; GET/HEAD/OPTIONS only
python "$HOME\.claude\skills\security-standard\scripts\security_probe.py" https://dev.example --openapi /api/docs-json  # + sweep every GET operation (SEC-41)
python "$HOME\.claude\skills\security-standard\scripts\dep_check.py" some-package               # before installing anything new
```

**Probe only what you own.** The probe sends 80 to 130 read-only requests to the address you give it. Pointing it at
someone else's system is not a use this project supports.

## Reference it from a repo (optional)

```powershell
python "$HOME\.claude\skills\security-standard\scripts\adopt.py" C:\path\to\repo --surfaces payments,model
```

Writes `.security-standard.json` (version, commit, which optional surfaces the repo has: `payments`, `sms`,
`storage`, `model`, `nextjs`, `uploads`) and a marked block in `CLAUDE.md`. `--vendor` pins a copy of the skill,
`--remove` undoes everything, `--dry-run` shows what would change. It never commits.

## Versions and feedback

- `skill/VERSION` and `CHANGELOG.md` say what changed (major: an ID removed or its meaning changed; minor: new or
  tightened rules; patch: wording, lists, tool tuning).
- `python scripts/check.py` and every `scripts/test_*.py` pass on each version. CI runs them all. `check.py` also
  verifies the ``app `XXX-nn` `` citations when the app standard is present beside this folder, and prints a warning
  when it is not.
- Found a mistake, or an attack the catalog lacks? Open an issue.

## Conventions

- **MUST**: don't ship without it. **SHOULD**: on by default; deviate only with a written reason. **MAY**: optional.
- **Verify** is the attack or the check; a Verify that only reads code isn't finished.
- **Probe only what you own.** Side-effect attacks (stuffing, races, SMS, resets) run against DEV with throwaway accounts.
- The standard never records a repo's status; `scripts/check.py` fails on status markers and release notes.

## Licence

- The text (`skill/SKILL.md`, `skill/references/`, `skill/templates/`, `docs/`, `README.md`, `CHANGELOG.md`,
  `index.html`) is under [Creative Commons Attribution 4.0 International](LICENSE-docs). Credit it as "Security
  Standard, by Qubicfold (github.com/crosservice/qubicfold-security-standard)".
- The code (every `.py` file and the CI workflow) is under the [MIT licence](LICENSE).
