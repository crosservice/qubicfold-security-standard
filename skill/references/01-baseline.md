# 01 — Baseline: standards mapping and secure-by-default code (`SEC-01..08`)

What every app, server and site does before any specific attack is considered: name the OWASP target, treat generated code as an outside contribution, authorize objects, allowlist fields, keep secrets server-side, keep injection sinks parameterized, ship no development surface, verify webhooks.

---

**SEC-01 MUST — The app names its OWASP target and every security audit maps to it.**
Target **ASVS 5.0 Level 2** for anything with accounts, payments or personal data; Level 1 is the floor for anything
public. A security audit (`docs/audits/security-<date>.md`) carries the Top 10 table below with each row's status, so
a whole class can't go unexamined because nobody owned it.

| OWASP Top 10 2025 | Owned here by |
|---|---|
| A01 Broken Access Control (includes SSRF, BOLA/IDOR) | app `IAM-33..38`, app `FE-07`, `SEC-03`, `SEC-09`, `SEC-19`, `SEC-21`, `SEC-22`, `SEC-24`, `SEC-41`, `SEC-42` |
| A02 Security Misconfiguration | app `EDGE-15..25`, app `OPS-01`, app `OPS-23`, `SEC-07`, `SEC-17`, `SEC-18`, `SEC-20`, `SEC-23` |
| A03 Software Supply Chain Failures | app `EDGE-30`, app `EDGE-33`, app `EDGE-34`, app `OPS-30`, `SEC-25`, `SEC-30..37` |
| A04 Cryptographic Failures | app `IAM-16`, app `DATA-18..21`, `SEC-10` |
| A05 Injection | app `EDGE-27`, app `TEST-21`, `SEC-06`, `SEC-28` |
| A06 Insecure Design | app `P-01..15`, `SEC-15`, `SEC-16`, `SEC-27`, `SEC-43` |
| A07 Authentication Failures | app `IAM-01..31`, `SEC-10..14` |
| A08 Software or Data Integrity Failures | app `BILL-03`, `SEC-08`, `SEC-25`, `SEC-36`, `SEC-44` |
| A09 Security Logging and Alerting Failures | app `IAM-42`, app `DATA-29`, app `OBS-*`, `SEC-11` |
| A10 Mishandling of Exceptional Conditions | app `P-01`, app `EDGE-02`, app `EDGE-28`, app `IAM-05` |

Any component with a public or machine-key API (a JSON or GraphQL backend, server actions, a game server's HTTP
endpoints, a Function) also carries the **OWASP API Security Top 10 (2023)** table in its audit:

| OWASP API Security Top 10 2023 | Owned here by |
|---|---|
| API1 Broken Object Level Authorization | `SEC-03`, app `IAM-35`, app `DATA-04` |
| API2 Broken Authentication | `SEC-10..14`, app `IAM-01..31`, app `IAM-41` |
| API3 Broken Object Property Level Authorization | `SEC-04` (writes), `SEC-42` (reads), app `EDGE-27`, app `EDGE-35` |
| API4 Unrestricted Resource Consumption | `SEC-43`, `SEC-27`, app `EDGE-07..11`, app `EDGE-29`, app `BILL-14` |
| API5 Broken Function Level Authorization | `SEC-41` (low-privilege sweep), app `IAM-33..38`, app `TEST-05` |
| API6 Unrestricted Access to Sensitive Business Flows | `SEC-11`, `SEC-15`, `SEC-16`, `SEC-27`, app `EDGE-01` |
| API7 Server Side Request Forgery | `SEC-21`, app `EDGE-26` |
| API8 Security Misconfiguration | `SEC-07`, `SEC-20`, `SEC-23`, app `EDGE-15..25`, app `EDGE-28` |
| API9 Improper Inventory Management | `SEC-41`, `SEC-26`, app `TEST-04`, app `IAM-40` |
| API10 Unsafe Consumption of APIs | `SEC-44`, `SEC-08`, `SEC-21`, app `EDGE-36` |

Companion lists, checked the same way when the surface exists: **OWASP Top 10 for LLM Applications (2025)** for
anything that calls a model (`SEC-28`), and the **CWE Top 25** as the vocabulary for findings. The development process maps to **NIST SSDF (SP 800-218)**: prepare
(app `P-10` tooling), protect (app `EDGE-34`, `SEC-05`), produce (this file's catalog and guardrails), respond (`SEC-30..33`).
*Verify:* the audit file has the Top 10 table (and the API table when there is an API), and no row is blank.

**SEC-02 MUST — AI-written code is reviewed as an outside contribution.** Code from an assistant compiles, passes the
tests it wrote, and is often exploitable in exactly the ways this catalog lists. Any change that touches auth, sessions,
payments, file paths, outbound URLs, redirects, uploads, storage rules, SQL, shell commands or model tool calls gets a
review against the matching `SEC` items before merge, and the commit cites them. `security_scan.py` runs in the local
gate (app `OPS-18`) on every commit, so the mechanical cases never reach review.
*Why:* the catalog below is the list of what assistants produce when nobody asks; each item has been seen in public
incidents involving AI-generated apps (e.g. CVE-2025-48757: generated Supabase apps shipped without row-level security).
*Verify:* the local gate runs the scanner and fails on a FAIL row; PR descriptions for those areas cite `SEC` IDs.

**SEC-03 MUST — Every server entry point authorizes the object, not just the user.**
Route handlers, server actions (each is a public POST endpoint whatever page it sits on), RPC, GraphQL resolvers, socket
events and webhooks each check that the caller may touch *this* record: queries are scoped by owner or tenant
(app `DATA-*` RLS where it applies), and another user's object answers 404, not 403. IDs in URLs are not secrets; a UUID
slows enumeration but authorizes nothing.
*Why:* broken object-level authorization is the first item of both the Top 10 (A01) and the API Top 10 (API1), and the
most common flaw in generated CRUD code: the handler checks "signed in" and then loads `params.id`.
*Verify:* an integration test per resource: user B requests user A's object by id through every verb and gets 404;
the same for a server action called directly with A's id.

**SEC-04 MUST — Writes take an explicit field allowlist.** No `update({ data: req.body })`, no object spread of
request input into the ORM, no `Object.assign(user, body)`. Fields such as `role`, `isAdmin`, `isSuperuser`,
`tenantId`, `ownerId`, `emailVerified`, `price`, `balance`, `credits`, `plan` and `status` are never client-settable
on a user path. DTO whitelisting (app `EDGE-27`) enforces it at the edge; this rule covers handlers that bypass DTOs
(server actions, form actions, scripts).
*Verify:* a test posts `{"role":"admin","tenantId":"<other>","emailVerified":true}` alongside a valid update and asserts
none of them changed.

**SEC-05 MUST — Secrets never reach the client bundle, the repo or a log.**
- Client-exposed env prefixes (`NEXT_PUBLIC_`, `VITE_`, `PUBLIC_`, `EXPO_PUBLIC_`) never carry a name containing
  `SECRET`, `PRIVATE`, `SERVICE_ROLE`, `PASSWORD` or a server API key. Keys that are public by design (Turnstile site
  key, Stripe publishable key, Supabase anon key, Sentry DSN, PostHog project key) are listed with a reason.
- The Supabase `service_role` key, Stripe secret keys, database URLs and JWT secrets are read only in server files.
  Assume everything in the browser bundle is published.
- A secret scanner (gitleaks or equivalent) runs pre-commit and over history before a repo's first push (app `LEGAL-26`).
- A leaked secret is rotated first, then purged; purging history without rotating protects nothing.
*Verify:* `security_scan.py` (client env names, `service_role` in a `'use client'` file, key-shaped literals); a grep of
the built `.next/static` / `dist` for the server keys' prefixes (`sk_live_`, `sk_test_`, `service_role`) finds nothing.

**SEC-06 MUST — Injection sinks take parameters, never concatenated input.**
SQL through the ORM or parameterized queries (app `TEST-21`); no `eval`, `new Function` or `vm` on input; shell through
`execFile`/`spawn` with an argument array, never `exec` with a template string; `dangerouslySetInnerHTML` (and
`v-html`, `innerHTML`) only on output of a sanitizer (DOMPurify) with a reason; HTML email templates escape every
interpolated value; markdown rendered from users or models has raw HTML off.
*Verify:* `security_scan.py` flags each sink; each remaining one is allowlisted with the reason it is safe.

**SEC-07 MUST — Production exposes no development surface.** No debug, seed, test-login or "impersonate" routes;
no GraphQL introspection or playground; no framework dev server (`next dev`, `vite`) facing users; no stack traces or
ORM messages in responses (app `EDGE-28`, app `IAM-05`); API docs gated (app `IAM-40`); admin UIs for datastores never public
(`SEC-20`). Routes that exist only for tests are compiled out of the production build, not hidden behind a flag.
*Verify:* the public-routes inventory (app `TEST-04`) has no debug entries; `security_probe.py` finds no stack trace in a
404/500 body; introspection query returns an error in production.

**SEC-08 MUST — Every inbound webhook verifies its signature over the raw body before acting.** Provider signature
(Stripe, GitHub, Resend, Twilio) checked with the provider's library against the unparsed body, timestamp tolerance
enforced (replay), idempotent by event id, and the handler re-reads the object from the provider's API when the event
drives money or access. An unsigned webhook is a public endpoint that edits your database (app `BILL-03` for billing).
*Verify:* a test sends the real payload with a wrong signature, then a correct one replayed after the tolerance; both
are refused with no side effect.
