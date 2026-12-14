# Security audit — <repo or component> against Security Standard v<version>

**Internal.** An audit lists open security gaps; keep it out of external decks and public notes (posture only).

| | |
|---|---|
| Repo / component | `<path or URL>` · profile(s) from `secure-app`: <W S P G D L I, + A> |
| Audited at | `<commit sha>` (<release / version>), <YYYY-MM-DD> |
| Environment attacked | <DEV URL> (side-effect attacks only here) · PROD probed read-only: <yes/no> |
| Surfaces | <payments, sms, storage, model, nextjs, uploads: from `.security-standard.json`; the rest are n/a> |
| Outcome | <N items checked · held · failed · unverified · n/a> |

Save in the audited repo as `docs/audits/security-<YYYY-MM-DD>.md`. If it is a combined app + security audit, use the
`secure-app` combined layout instead.

---

## 1. Tool runs

```
security_scan.py <repo>        -> <summary line>
security_probe.py <DEV url>    -> <summary line, request count>
  --openapi <spec> [--user-header] -> <operations swept, summary>   (with an API, SEC-41)
pnpm audit --prod / osv-scanner -> <summary>
```

## 2. OWASP Top 10 2025 (`SEC-01`)

| Category | Status | Evidence (IDs checked, probe or test output) |
|---|---|---|
| A01 Broken Access Control | | |
| A02 Security Misconfiguration | | |
| A03 Software Supply Chain Failures | | |
| A04 Cryptographic Failures | | |
| A05 Injection | | |
| A06 Insecure Design | | |
| A07 Authentication Failures | | |
| A08 Software or Data Integrity Failures | | |
| A09 Security Logging and Alerting Failures | | |
| A10 Mishandling of Exceptional Conditions | | |

### OWASP API Security Top 10 2023 (`SEC-01`, when the component has an API)

| Category | Status | Evidence |
|---|---|---|
| API1 Broken Object Level Authorization | | |
| API2 Broken Authentication | | |
| API3 Broken Object Property Level Authorization | | |
| API4 Unrestricted Resource Consumption | | |
| API5 Broken Function Level Authorization | | |
| API6 Unrestricted Access to Sensitive Business Flows | | |
| API7 Server Side Request Forgery | | |
| API8 Security Misconfiguration | | |
| API9 Improper Inventory Management | | |
| API10 Unsafe Consumption of APIs | | |

## 3. Catalog results

One row per applicable item. **Held** means the attack was run and failed; never "held" without the attack.

| ID | Level | Attack run | Result | Evidence | Fix |
|---|---|---|---|---|---|
| SEC-xx | MUST | | held \| **succeeded** \| unverified \| n/a | | |

## 4. Findings

Ordered by severity, each linked to an ID. Use the `SEC-31` deadline for anything with a CVE.

### Critical / High
1. **<one-line defect>.** <what an attacker gets, who is affected>. → `SEC-xx`

### Medium
### Low

## 5. Security gate (`06-security-gate.md`)

Only when this audit is a release or go-live gate. Tick each line with evidence from the running box.

## 6. Follow-up

Each fix's ledger id or PR. When fixes ship, add a "Closed by <release>" table and re-run the attack for each.
