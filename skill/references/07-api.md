# 07 — The API surface (`SEC-41..44`)

What an API answers, to whom, how much one request may cost, and what it believes from the APIs it calls. `SEC-03`
(whose record) and `SEC-04` (which fields a write may set) already hold for every entry point; this file adds the
inventory those checks run over, the read side of field authorization, per-request cost, and inbound trust. With
`SEC-01`'s OWASP API Security Top 10 table, every API category has an owner.

---

**SEC-41 MUST — Every endpoint is in an inventory with its auth level, and nothing outside the inventory answers.**
The inventory lists every way in: route handlers, server actions, RPC and GraphQL operations, socket events, webhooks
and machine-key routes, on every host and every version. It is generated from the code (the OpenAPI document, a route
scan or the framework's route manifest), never kept by hand, and each entry records its auth level: `public`, `user`,
`admin` or `machine`. In an OpenAPI document that is `x-auth` on the operation, beside `security` (`security: []` for
public).
- A public entry carries a written reason, and a stale one fails (app `TEST-04`).
- A retired API version has a sunset date in the inventory and answers 404 or 410 after it. A `v1` kept "for the old
  mobile app" is an entry like any other and gets the same checks as `v2`.
- Non-production hosts (staging, preview deploys, `dev.` names, a forgotten Function URL) are in the inventory too.
  They run real code and often hold real data, so they sit behind auth or an access gate (Cloudflare Access, Vercel
  deployment protection), never public by default. Host names come from the `SEC-26` DNS inventory.
- The inventory is swept as an attacker: no credentials against every entry, and a low-privilege user against every
  `admin` entry. That second sweep is function-level authorization (API5): a signed-in user calling an admin route.
*Why:* Optus (2022): an API endpoint that needed no authentication returned customer records for sequential ids, about
ten million people. Forgotten and old endpoints are where the checks are missing, because nobody adds a check to an
endpoint nobody lists.
*Verify:* `security_probe.py <DEV url> --openapi <spec>` calls every GET operation with no credentials and, with
`--user-header`, every `admin` GET as a throwaway low-privilege DEV user; a non-public operation that answers 2xx is a
FAIL, and so is an older API version still answering. Write operations are swept by an integration test (no
credentials, then a plain user, against every POST, PUT, PATCH and DELETE: 401, 403 or 404, with no side effect). A
route-scan test fails when the code has a route the inventory lacks.

**SEC-42 MUST — Responses carry an allowlist of fields, never the record.**
A handler returns a type built for its caller: `select` in the query, a response DTO or serializer that drops unknown
fields, or a mapper. Never `return user`, `res.json(row)`, a raw ORM entity, `SELECT *` into JSON, or an `include` of
a relation whose whole row rides along (`include: { owner: true }` sends the owner's email and password hash).
- **Never-return fields:** password hashes and salts, MFA and TOTP secrets, recovery codes, reset, verification and
  refresh tokens, API-key hashes, session ids, internal notes and flags, another tenant's ids, and personal data the
  caller isn't entitled to. A response carrying one is a finding even when the UI hides it: the API is the product
  the attacker uses.
- **Server components are responses.** In Next.js, props passed from a server component to a client component are
  serialized into the page, so a whole `user` row handed to a client component is published. Pass only the fields the
  component renders; React's `experimental_taintObjectReference` and `experimental_taintUniqueValue` can enforce it.
- **GraphQL** authorizes fields, not only types: a field only an admin may read is checked in its resolver or schema
  directive, or isn't on the type a user can query.
- Error bodies and validation messages don't echo the stored record.
*Why:* Peloton (2021): the API returned private members' age, gender, city and weight to any signed-in caller; the app
simply didn't display them. Generated CRUD code returns whatever the ORM returned.
*Verify:* the e2e suite plants a canary in every never-return column of its test users and fails if any response
body or rendered page in the run contains it (app `TEST-28`; for Next.js that includes the `self.__next_f` payload
in the HTML). `security_probe.py` fails any response whose JSON carries a never-return key with a value.

**SEC-43 MUST — One request can't cost more than a bounded amount.**
Rate limits count requests (app `EDGE-07..11`). This bounds what each request may do.
- Page size is clamped on the server (app `EDGE-27`): `limit=100000` gets the ceiling, not a table dump. Exports and
  reports run as queued jobs with a per-tenant concurrency of one or two.
- Every array and string in input has a maximum (`@ArrayMaxSize`, `@MaxLength`, zod `.max()`), and bulk endpoints cap
  the batch.
- **GraphQL:** a depth limit, a complexity or cost budget, caps on aliases and batched operations, and persisted
  queries for public clients where possible. One request with a thousand aliases of `login` is a thousand guesses
  that a per-request limiter counts as one.
- Regular expressions that run on input are linear-time or get bounded input (ReDoS). Image, PDF and archive
  processing has pixel, page and decompressed-size caps (zip bombs).
- Calls that cost money (model calls, SMS, email, paid lookups) have per-user and per-tenant budgets (`SEC-27`,
  app `BILL-14`), and server timeouts end runaway requests.
*Why:* Cloudflare (July 2019): one regular expression with catastrophic backtracking took its edge offline worldwide.
Alias batching to get around login and OTP rate limits is a standard step in OWASP's GraphQL testing guide.
*Verify:* tests send `?limit=100000` and get at most the ceiling, send an input array one over its maximum and get
400, and on GraphQL send a query nested past the depth limit and one with 100 aliases, both refused before any
resolver runs. `security_scan.py` marks each GraphQL server for this review.

**SEC-44 MUST — What comes back from an API you call is input, not truth.**
- Responses from providers, partners and your own other services are parsed against a schema (zod, pydantic,
  class-validator) before use, with a timeout and a response size cap. A malformed answer is a handled error, never
  a 500 or a half-finished write.
- TLS verification is never turned off: no `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`,
  `verify=False` or `InsecureSkipVerify: true` outside tests.
- A URL a provider hands back is caller-influenced: it goes through `safeFetch` (app `EDGE-26`, `SEC-21`), redirects
  included.
- Anything that grants money or access is re-read from the provider by id, not trusted from the payload (`SEC-08`).
  Identity claims are checked: OIDC `iss`, `aud`, `exp` and `nonce`, and an email from a provider links or creates an
  account only when the provider marks it verified and is authoritative for it (`SEC-12`).
- Provider text shown to users is escaped like any other input (`SEC-06`); provider text sent to a model is untrusted
  (`SEC-28`).
*Why:* nOAuth (2023): apps that trusted the mutable `email` claim from Microsoft Entra ID let an attacker put a
victim's address on an account in their own tenant and sign in to the app as the victim. Integrations get trusted
because "it's our provider", but the provider's data is whatever an attacker managed to put there.
*Verify:* tests stub each provider with a malformed body, an oversized body, a slow answer and a redirect to
`169.254.169.254`, and assert a clean refusal with no write. `security_scan.py` fails on TLS verification turned off
outside tests.
