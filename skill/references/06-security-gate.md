# 06 — The security gate

Run it before the first real user touches a component, before every release that changes the proxy, auth, routing,
framework version or dependencies, and quarterly. Every line is checked **against the running box**, not the code.
Copy it into the release notes or the audit and tick each line with evidence (command output, probe run, test link).
For a web app it runs alongside app `11-go-live-checklist.md`; the `secure-app` bridge says which lines apply to a
game server, a static site or a desktop tool.

## A. Every release
- [ ] `security_scan.py` exits 0 on the deployed sha — `SEC-38`
- [ ] `pnpm audit --prod --audit-level high` (or `osv-scanner`) clean on the deployed sha, or the finding is accepted in `docs/security/` — `SEC-35`
- [ ] Every dependency added since the last release has a `dep_check.py` result in its PR — `SEC-34`
- [ ] Lockfile resolves only from the chosen registry — `SEC-36`
- [ ] `security_probe.py https://<env>` has no FAIL; every WARN fixed or recorded — `SEC-38`
- [ ] With an API: the probe's `--openapi` sweep of the deployed spec has no FAIL, and the inventory names every route the code has — `SEC-41`

## B. Go-live (and quarterly)
- [ ] A security audit under 100 days old, run against DEV, has a result for every catalog row, the OWASP Top 10 table and (with an API) the API Top 10 table — `SEC-01`, `SEC-39`
- [ ] Protected pages and server actions refuse a request carrying `x-middleware-subrequest` and no session — `SEC-09` (Next.js)
- [ ] `/.git/HEAD`, `/.env` and `*.map` return 404 by content — `SEC-17`, `SEC-18`
- [ ] Every HTML response refuses framing — `SEC-23`
- [ ] Off-box port scan of every public IP: only 80/443 (and SSH if not tunnelled) open — `SEC-20`
- [ ] Containers can't reach `169.254.169.254` — `SEC-21`
- [ ] With only the anon key: no table rows, no bucket listing, no other user's file — `SEC-19` (Supabase, Firebase, object storage)
- [ ] A second user gets 404 for the first user's records through every route and server action — `SEC-03`
- [ ] A low-privilege user gets 401, 403 or 404 from every `admin` operation, and anonymous callers from every non-public one, writes included — `SEC-41`
- [ ] No staging, preview or older-version API answers without auth — `SEC-41`
- [ ] The e2e canary for never-return fields appears in no response or rendered page — `SEC-42`
- [ ] `limit` past the ceiling, oversized arrays and (GraphQL) deep or alias-batched queries are refused — `SEC-43`
- [ ] Each provider stubbed with a malformed, oversized and slow answer is refused cleanly with no write — `SEC-44`
- [ ] Once-only actions succeed once under 50 parallel requests — `SEC-15`
- [ ] Checkout ignores client prices; the success URL grants nothing — `SEC-16` (payments)
- [ ] SMS geo allowlist, per-number cap and daily spend kill switch in place — `SEC-27` (SMS)
- [ ] Prompt-injection test set passes; model tools run as the caller — `SEC-28` (model features)
- [ ] DNS inventory has no dangling records; CAA set — `SEC-26`
- [ ] SBOM stored with the release — `SEC-33`
- [ ] `/.well-known/security.txt` live with an unexpired `Expires:` — `SEC-40`

## C. When an advisory lands
- [ ] Triage row and deadline recorded within one working day — `SEC-31`
- [ ] Fleet sweep run when more than one repo could be affected — `SEC-32`
- [ ] Every deployment looked at live (running, what answers from outside, the version on the box) and given a verdict: exposed, present but not reachable, or not affected — `SEC-32`
- [ ] A "not reachable" verdict names its control, and a "feature off" mitigation is in the repo's config source as well as on the box — `SEC-31`
- [ ] `docs/security/<CVE-ID>.md` in each affected repo, with behavioural evidence from the running box; no proof of concept sent at a live box — `SEC-32`
