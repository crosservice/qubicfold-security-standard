# Changelog

The app standard and the `secure-app` bridge named below are companions that are not published (see the README).

## 1.2.0 (2026-11-24)

Five lessons from running `SEC-31` and `SEC-32` on a real advisory. Rules are tightened; no ID is added.
- `SEC-32`: the fleet pass gains a live step. After the repo sweep, look at each deployment (is it running, what
  answers from outside, the version on the box) and give it one of three verdicts: exposed, present but not reachable,
  not affected. Repo pins miss anything installed from a distro package.
- SP-01 and `SEC-32`: where no attack is safe to run (memory corruption, a crash), no proof of concept is sent at a
  live box. The accepted evidence is named: the reachable feature is off as seen from outside, the vendor's or
  distro's changelog names the CVE, and the running binary is the new one. This is the answer app `EDGE-31` lacked for
  such flaws.
- `SEC-31`: a "not reachable" verdict names the control that keeps it so, and a "feature off" mitigation is applied
  where deploys render config from, not only on the box.
- `SEC-29` (with pointers from `SEC-28` and `SEC-34`): build and CLI output addressed to an agent is data, and a
  dependency change it suggests goes through the admission check before anything runs.
- `SEC-32` and `templates/security-note.template.md`: the fleet record is a profile folder or one instructions file
  with an outcome section. Its default home is a lasting folder outside any one repo (`cve-profiles/<CVE-ID>/`), and
  each note gives the record's real path. The template gains the verdict, the live facts per deployment and the stand-in
  evidence.
- `SKILL.md` (mode 3) and the security gate (section C) carry the new steps.
- Counts unchanged: 44 IDs (41 MUST / 3 SHOULD / 0 MAY). The `secure-app` matrix needs no new row.

## 1.1.0 (2026-11-12)

The API surface: the OWASP API Security Top 10 was named in `SEC-01` but had no table, and four of its categories had
no requirement.
- `SEC-01`: an **OWASP API Security Top 10 (2023)** table, carried by the audit of any component with a public or
  machine-key API; the Top 10 rows for A01, A06 and A08 name the new IDs. The audit template has the table.
- **New `references/07-api.md`** (`SEC-41..44`):
  - `SEC-41` MUST: every endpoint is in a generated inventory with its auth level (`x-auth` in OpenAPI), across hosts
    and versions; retired versions answer 404/410; preview and staging hosts are gated; the inventory is swept with no
    credentials and as a low-privilege user (API5, API9; Optus 2022).
  - `SEC-42` MUST: responses carry a field allowlist, never the record; never-return fields; Next.js server-to-client
    props count as responses; GraphQL field authorization (API3 read side; Peloton 2021).
  - `SEC-43` MUST: per-request cost bounds: page-size ceilings, array and string maxima, GraphQL depth, cost, alias
    and batch caps, ReDoS and decompression caps (API4; Cloudflare 2019).
  - `SEC-44` MUST: responses from APIs you call are validated input; TLS verification never off; OIDC claims and
    provider emails checked (API10; nOAuth 2023).
- `security_probe.py`: `--openapi <spec>` sweeps every GET operation with no credentials, `--user-header` sweeps
  `admin` operations as a low-privilege DEV user, lower API versions are tried; public API docs (app `IAM-40`) and
  never-return fields in JSON responses are checked on every run. Still GET/HEAD/OPTIONS only.
- `security_scan.py`: `tls-verify-off` (FAIL, `SEC-44`) and `graphql-server` (INFO, `SEC-43`).
- Security gate and guardrails: inventory sweep, low-privilege sweep, never-return canary, request-cost and hostile
  provider lines.
- Counts: 44 IDs (41 MUST / 3 SHOULD / 0 MAY). Needs app standard 1.6.0 (`EDGE-35`, `EDGE-36`, `TEST-28`).

## 1.0.0 (2026-11-11)

First release. Split out of the app standard, where it was drafted as a `SEC` domain (unreleased), so it can apply to
every kind of component and version on its own; the `secure-app` bridge skill joins it to the app standard.
- **Baseline** (`SEC-01..08`): OWASP Top 10 2025 mapping and ASVS 5.0 Level 2 target, with the API Top 10, LLM Top 10,
  CWE Top 25 and NIST SSDF alongside; generated code reviewed as an outside contribution; object-level authorization
  on every entry point including server actions; field allowlists; secrets out of client bundles; parameterized sinks;
  no development surface in production; signed webhooks.
- **The AI-coding attack catalog** (`SEC-09..29`), each verified by running the attack: Next.js middleware-header
  bypass (CVE-2025-29927), weak JWT secrets and algorithm confusion, credential stuffing, account pre-hijacking, reset
  poisoning including array-parameter delivery (CVE-2023-7028), user enumeration, race conditions, client-set prices,
  `.git`/`.env` downloads, source maps, Supabase/Firebase/bucket reads (CVE-2025-48757), open databases, SSRF to cloud
  metadata, path traversal and the nginx alias off-by-slash, clickjacking, open redirects, polyfill.io-style CDN
  scripts, subdomain takeover, SMS pumping, prompt injection, and the coding agent as attack surface.
- **CVE research** (`SEC-30..33`), **dependencies** (`SEC-34..37`), **proving it** (`SEC-38..40`), the **security
  gate** (`06-security-gate.md`) and six guardrail tests.
- Principles SP-01..07; app-standard IDs cited as ``app `IAM-20` `` and checked against a sibling clone.
- Tools: `security_scan.py` (static, heuristic, reasoned allowlist failing on stale entries, test files and
  placeholder keys softened), `security_probe.py` (read-only, owner-run), `dep_check.py` (npm and PyPI against the
  registries and OSV), `adopt.py` (optional surfaces: payments, sms, storage, model, nextjs, uploads). Self-tests for
  all four; the scanner was tuned against three real repos before release.
- Counts: 40 IDs (37 MUST / 3 SHOULD / 0 MAY).
