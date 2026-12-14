# Reviewing the security standard

Attacks and advisories move faster than rules. This review keeps the catalog, the banned lists and the tools current.

## Monthly (on the 1st)

1. **Compromised hosts and packages.** Check the month's supply-chain incidents (npm and PyPI worm reports, CDN or
   domain ownership changes, hijacked GitHub Actions). Add newly compromised script hosts to `BANNED_HOSTS` in both
   `skill/scripts/security_scan.py` and `skill/scripts/security_probe.py`, and to `SEC-25`'s list.
2. **KEV.** Check CISA's Known Exploited Vulnerabilities additions against the stack (the runtime, framework,
   database and proxy each repo pins, plus anything in the repos' lockfiles that `osv-scanner` flags). Anything listed
   starts a `SEC-31` triage in the affected repos.
3. **Tools.** Run the self-tests; run `security_scan.py` over two or three real repos and look at the noise. A WARN
   that is wrong more often than right gets a `skip_line`, a narrower pattern, or is dropped.

## Quarterly (January, April, July, October)

4. **Reread the rules.** `01-baseline.md` and `02-attack-catalog.md` against the current OWASP Top 10, ASVS, API
   Top 10 and LLM Top 10, and the quarter's public incidents involving AI-built apps. An attack class that keeps
   landing becomes a new catalog item **with its Verify written as the attack**; a pattern the scanner or probe can
   detect gets a rule and a self-test case (bad fixture fires, good fixture stays clean).
5. **Deadlines.** Check the `SEC-31` table against what actually happened: deadlines missed twice mean the process
   or the table is wrong.
6. **Crosswalk.** Where the companions are in use (they are not published), tell the `secure-app` bridge about any
   new ID (its profile table and crosswalk), and the app standard about any app ID this standard now cites.

## Shipping a change

Bump `skill/VERSION` (major: an ID removed or its meaning changed; minor: new or tightened rules; patch: wording, lists,
tool tuning), add a `CHANGELOG.md` entry, run `python scripts/check.py` and every `scripts/test_*.py`, and open a PR.
Even a review with no changes leaves a dated line in the CHANGELOG under "Reviews".
