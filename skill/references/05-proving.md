# 05 — Proving it (`SEC-38..40`)

The scanner in the gate, the probe against the deployed thing, the attacker's pass by hand, and a way for outsiders to report.

---

**SEC-38 MUST — The scanner gates commits, and the probe runs against the deployed app.**
- `security_scan.py <repo>` in the local gate and CI Fast gate (app `OPS-18`); FAIL rows block; WARN rows are either fixed or
  allowlisted in `.security-scan-allow.json` with a reason (stale entries fail, app `P-11`).
- `security_probe.py <url>` against DEV after every change to the proxy, headers, framework version or routing, against
  PROD as part of the go-live checklist (`06-security-gate.md`, run with app `11-go-live-checklist.md`), and monthly.
*Verify:* both scripts' latest output is in the deploy log or the audit.

**SEC-39 MUST — Before go-live and every quarter, someone runs the catalog as an attacker.** The probe automates only
what can be checked safely from outside. The rest (`SEC-03` cross-user ids, `SEC-10` cracking, `SEC-11` stuffing,
`SEC-12` pre-hijack, `SEC-13` reset poisoning, `SEC-14` timing, `SEC-15` races, `SEC-16` price tampering, `SEC-19`
anon-key reads, `SEC-21` SSRF from inside, `SEC-27` SMS pumping, `SEC-28` injection set, `SEC-41` write and low-privilege sweeps,
`SEC-43` cost limits, `SEC-44` hostile provider answers) is run by hand or by script
against **DEV**, with results in `docs/audits/security-<YYYY-MM-DD>.md` carrying the `SEC-01` Top 10 table (and the API table when
there is an API).
*Verify:* the latest security audit is under 100 days old, and every catalog row has a result.

**SEC-40 SHOULD — Researchers know where to report.** `/.well-known/security.txt` (RFC 9116) with `Contact:` (a
monitored address), `Expires:` under a year out, and `Policy:` if there is one; reports are acknowledged within 3
business days and tracked like an advisory (`SEC-31`).
*Verify (probe):* `/.well-known/security.txt` returns text with `Contact:` and an unexpired `Expires:`.

## Guardrail tests

Tests a repo adds to its own suite so a bug class can't come back. Each keeps a reasoned allowlist, fails on new and
stale entries, and asserts its detector still finds something (app `P-04`, app `TEST-*` pattern).

| Guardrail | Refuses | For |
|---|---|---|
| Security scan in the gate | A FAIL from `security_scan.py`; an allowlist entry without a reason, or that no longer matches | `SEC-38` |
| Object-level authorization | Any resource route or server action that returns another user's record by id; asserts the number of resources covered is at least the number of routes found | `SEC-03` |
| Limited actions under concurrency | A once-only or N-times action (redeem, claim, accept, spend) that succeeds more than allowed under 50 parallel identical requests | `SEC-15` |
| Client env names | A client-exposed variable (`NEXT_PUBLIC_`, `VITE_`) whose name says secret, private, service role or password | `SEC-05` |
| Absolute URLs from config | Any link builder (reset, invite, OAuth, Stripe URLs) that reads `Host`, `X-Forwarded-Host` or `Origin` | `SEC-13` |
| Injection test set | A model tool call without confirmation, an outside URL rendered from model output, a secret string in any output | `SEC-28` |
| Route inventory | A route, server action or operation in the code that the inventory lacks, an inventory entry with no auth level, a public entry without a reason; asserts the number of routes found is at least the inventory's size | `SEC-41` |
| Unauthenticated sweep | Any non-public operation, write methods included, answering 2xx to no credentials, or any `admin` one answering 2xx to a plain user | `SEC-41` |
| Never-return canary | A canary planted in password-hash, secret and token columns appearing in any response body or rendered page during the e2e run | `SEC-42` |
| Request cost | A list endpoint returning more than its ceiling; an input array or string over its maximum accepted; a GraphQL query over the depth or alias cap resolved | `SEC-43` |
