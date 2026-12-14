# 00 — Principles, scope and conventions

> A security standard for small teams that ship quickly with AI help. Its companions (not published) say how to build:
> an app standard for web apps, a game standard for games. This one takes the outside view across all of them:
> the published standards (OWASP Top 10 2025, ASVS 5.0, the API and LLM Top 10s), the attacks that keep landing on
> software written quickly with AI help, and the two processes that keep shipped software safe after its last review:
> **CVE research** and **dependency validation and re-validation**. **It says what any project must do; it never
> records how one repo measures up.** That is an audit, written in the audited repo (`templates/audit-report.template.md`).

## Scope

Everything you ship that a stranger can reach, or that runs code a stranger wrote:
- web apps and their APIs (the app standard's territory),
- game servers, companion websites and static sites,
- desktop tools with a local endpoint, Claude Code plugins and MCP servers,
- the development loop itself: the coding agent, CI, the dependency tree.

Which `SEC` IDs apply to which kind of component is the **`secure-app` bridge skill**'s job (its profiles reuse the
hybrid standard's letters: W web app, S server, P static site, G game client, D desktop, L local service, I
integration, plus A for anything that calls a model). This standard states each requirement once.

## How it relates to the app standard

The app standard owns **mechanisms** (how login, `safeFetch`, the proxy headers and RLS are built). This standard owns
**attacks and processes**: the probe that proves a mechanism holds, the variants generated code gets wrong, the defence
in depth around it, and the CVE and dependency routines. Where both speak, an item here cites the app ID as
``app `IAM-20` `` and adds only what is missing. `scripts/check.py` fails if a cited app ID doesn't exist, when the
app standard is present to check against. When the two disagree, the stricter wins (the bridge's crosswalk records
each case). The app standard and the bridge are not published; the README lists what each citation prefix covers.

## Conventions

- **Requirement IDs** are stable: `SEC-01` .. `SEC-44`. Cite them in commits, PRs, audits and CVE notes.
- **MUST** = don't ship without it. **SHOULD** = on by default; deviate only with a written reason. **MAY** = optional.
- **Why:** the public incident or CVE that shows the attack is real. **Verify:** the attack or check that proves the
  control holds. **A requirement whose Verify is reading the code is not finished**; the attack catalog's Verify is
  always the attack, run against DEV.
- **Example:** where a reference implementation exists, the item names it; otherwise the app standard's cited ID has one.

## Principles

**SP-01 Verify by attack.** A control is met when the attack fails against the running thing, not when the code looks
right. Code review finds intent; probes find behaviour. The one exception is a flaw where no attack is safe to run:
memory corruption, or anything that could crash or corrupt its target. No proof of concept is run against a live box
for those, and the accepted evidence is named instead (`SEC-32`): the feature that reaches the flaw is off as seen from
outside, the vendor's or distro's changelog for the installed package names the CVE, and the running binary is the new
one.

**SP-02 Assume the attacker can read everything public.** The client bundle, source maps, the repo's history, DNS,
the anon key, the system prompt, error pages. Secrets live only where no visitor can reach them.

**SP-03 One missed caller is enough, so defend in depth.** An application control (`safeFetch`, an ownership check)
plus a structural one (a network block, RLS, a constraint) that holds when the first is forgotten.

**SP-04 Exploitability decides urgency.** Reachable before authentication, listed in KEV, a public exploit: those set
the deadline, not the CVSS number.

**SP-05 Nothing stays clean.** A dependency, a domain, a CDN host or a floor that was safe when chosen is re-checked on
a schedule and on events.

**SP-06 Generated code is an outside contribution.** It gets the review a stranger's pull request would, against this
catalog, before merge. The agent that writes it is part of the attack surface too.

**SP-07 Probe only what you own.** The tools here are read-only and owner-run. Attacks with side effects (stuffing,
races, SMS, resets) run against DEV with throwaway accounts, never against production users or anyone else's systems.

## Document map

| File | Covers | IDs |
|---|---|---|
| `01-baseline.md` | OWASP Top 10 / ASVS mapping, generated-code review, object authorization, mass assignment, secrets, injection, dev surfaces, webhooks | `SEC-01..08` |
| `02-attack-catalog.md` | The AI-coding attack catalog, one item per attack, each verified by the attack | `SEC-09..29` |
| `03-cve-research.md` | Advisory sources, triage deadlines, fleet sweep, per-repo notes, SBOM | `SEC-30..33` |
| `04-dependencies.md` | Admission check, re-validation schedule, lockfile integrity, fewer dependencies | `SEC-34..37` |
| `05-proving.md` | Scanner in the gate, probe against the deployed thing, the attacker's pass, `security.txt`, guardrail tests | `SEC-38..40` |
| `06-security-gate.md` | The release and go-live security gate, checked against the running box | — |
| `07-api.md` | The API surface: endpoint inventory and sweep, response fields, per-request cost, trusting the APIs you call | `SEC-41..44` |

## Tools (`skill/scripts/`)

- `security_scan.py <repo>`: read-only static scan for the catalog's patterns. FAIL rows are findings; WARN rows need a
  person; INFO marks sites to review by hand. Test and fixture files, and placeholder-looking keys, drop one level.
  Exceptions go in `.security-scan-allow.json` with a reason; stale entries fail.
- `security_probe.py <url>`: read-only black-box probe of a deployed app (GET/HEAD/OPTIONS, about 80 to 130 requests,
  paced). **Only against something you own (SP-07).**
- `dep_check.py <package>`: the admission check for a new npm or PyPI dependency (`SEC-34`).
- `adopt.py <repo>`: records that a repo follows this standard, and which optional surfaces it has.
