---
name: security-standard
description: A security standard for everything a small team ships with AI help (web apps, game servers, sites, desktop tools, plugins). Use for a security review, pentest or "is this safe" check of an app or repo; OWASP Top 10, ASVS, API or LLM Top 10 questions; a new CVE or advisory (triage, fleet sweep, per-repo note); vetting a new or AI-suggested dependency, GitHub Action, MCP server or plugin; re-validating dependencies; a release security gate; and reviewing AI-written code for the attacks it invites, such as the Next.js middleware-header login bypass, .git/.env or source-map exposure, Supabase RLS and storage reads, client-set prices, credential stuffing, open databases being wiped, polyfill.io-style CDN scripts, SMS pumping, prompt injection, weak JWT secrets, race conditions, account pre-hijacking, subdomain takeover, SSRF to cloud metadata, ../ path traversal, password-reset poisoning, clickjacking, open redirects and user enumeration; and API exposure: validating API endpoints, unauthenticated or forgotten routes and old API versions, responses that leak fields, GraphQL depth and alias batching, and trusting the APIs you call. Provides SEC requirement IDs whose verification is the attack itself, a security gate, CVE and dependency procedures, an audit format, and security_scan.py, security_probe.py and dep_check.py.
---

# Security standard

The outside view across everything you ship: published standards, the attacks that keep landing on software written
quickly with AI help, and the CVE and dependency routines that keep it safe after the last review. Every requirement
has a stable ID (`SEC-01`..`SEC-44`), a MUST/SHOULD/MAY level, the public incident that shows the attack is real
(**Why:**) and a **Verify** that is the attack or check itself.

**The standard says what any project must do.** It never records how a repo measures up; that is an audit, kept in the
audited repo.

**Its companions are not published.** An app standard owns the mechanisms (login, `safeFetch`, headers, RLS) and this
standard cites its IDs as ``app `IAM-20` ``; each `SEC` item still states its own rule in full. A `secure-app` bridge
skill says which `SEC` IDs apply to a web app, a game server, a static site or a desktop tool. When either is
installed, use it. When neither is, decide for each component which items don't apply and record them as `n/a` with
the reason. The repo's README lists what each citation prefix covers.

## Files

- `references/00-principles.md`: **read first.** Scope, how it relates to the app standard, conventions, the seven
  principles (SP-01 verify by attack .. SP-07 probe only what you own), the tools.
- `references/01-baseline.md` (`SEC-01..08`): OWASP Top 10 2025 / ASVS 5.0 mapping, generated-code review, object
  authorization, mass assignment, secrets, injection, dev surfaces, webhooks.
- `references/02-attack-catalog.md` (`SEC-09..29`): the AI-coding attack catalog, one item per attack.
- `references/03-cve-research.md` (`SEC-30..33`) · `04-dependencies.md` (`SEC-34..37`) · `05-proving.md`
  (`SEC-38..40` and the guardrail tests) · `06-security-gate.md` (release, go-live and advisory gate).
- `references/07-api.md` (`SEC-41..44`): the API surface: an endpoint inventory swept with no credentials and as a
  low-privilege user, response field allowlists, per-request cost (GraphQL depth and aliases), and treating the APIs
  you call as input. `SEC-01` carries the OWASP API Top 10 table that maps to it.
- `templates/`: audit report, CVE note, `security.txt`, scanner allowlist.
- `scripts/security_scan.py <repo>` · `scripts/security_probe.py <url>` · `scripts/dep_check.py <pkg>` ·
  `scripts/adopt.py <repo>`.
- `VERSION`. Source: `github.com/crosservice/qubicfold-security-standard`. Change the standard there, never from another repo.

Load only the files the task touches.

## Modes

### 1. Review or audit: "security review", "pentest this", "is this safe", "OWASP check"
1. Ask which component and environment. **Probe only what the user owns, and run side-effect attacks only on DEV** (SP-07).
2. Run `scripts/security_scan.py <repo>`; if deployed, `scripts/security_probe.py <DEV url>`, adding
   `--openapi <spec>` (and `--user-header` for a throwaway low-privilege DEV user) when there is an API. FAIL rows
   are findings; a WARN is not a finding until a person has looked at it.
3. Work through `01-baseline.md` and `02-attack-catalog.md`, using the `secure-app` profile list (when installed) to
   decide what is `n/a`. Run each applicable Verify; record the attack you ran and what came back.
4. Write `docs/audits/security-<YYYY-MM-DD>.md` in the audited repo from `templates/audit-report.template.md`, with the
   `SEC-01` Top 10 table filled, and the API Top 10 table when the component has an API. Never "met" without evidence; "unverified" otherwise. Results never go in the standard.
5. External decks and public notes give posture only, never itemized open issues.

### 2. Writing or reviewing code
For changes to auth, sessions, payments, file paths, outbound URLs, redirects, uploads, storage rules, SQL, shell,
model tools, or what an API route returns or calls (`07-api.md`): check the matching catalog items before calling it done (`SEC-02`), run the scanner, cite the IDs in the
commit.

### 3. An advisory lands
Triage with the `SEC-31` table and record the deadline. When more than one repo could be affected, run the fleet pass
(`SEC-32`): sweep every repo, then look at what is running on each box (repo pins miss distro packages), and give each
deployment a verdict: exposed, present but not reachable, or not affected. Keep one fleet record (a profile folder or
one instructions file with an outcome section) in a lasting place outside any one repo, by default
`cve-profiles/<CVE-ID>/`, never only in a scratch folder. Write `docs/security/<CVE-ID>.md` per affected repo from `templates/security-note.template.md`. Verify the
fix by behaviour on the running box; for memory corruption, never send a proof of concept at a live box (SP-01 names
the evidence that stands in). A "feature off" mitigation goes into the repo's config source as well as onto the box
(`SEC-31`). Public release notes get one plain line ("more secure"), never the mechanism or the hole.

### 4. A new dependency (npm, PyPI, an Action, an MCP server, a plugin, a skill)
Run `scripts/dep_check.py <name>` first (`SEC-34`). BLOCK: don't install. REVIEW: write the reason down or pick
another. A name an assistant suggested gets checked before anything else.

### 5. Reference: "adopt the security standard", or when creating a new repo
Ask once whether to reference it. On yes: `python <this skill>/scripts/adopt.py <repo> --surfaces <list>` with any of
`payments, sms, storage, model, nextjs, uploads` (left out = undecided). It writes `.security-standard.json` and a
marked `CLAUDE.md` block, never commits; `--vendor` pins a copy, `--remove` undoes it.

## Rules that override convenience

- An attack that succeeds against DEV is a finding even if the code "looks right" (SP-01).
- A secret that reached a client bundle, a repo or a log is rotated before anything else (`SEC-05`).
- Every exception carries a written reason in an allowlist that fails on stale entries (app `P-11`).
- Never probe, scan or attack a system the user doesn't own, and never run stuffing, race, SMS or reset attacks against
  production users.
