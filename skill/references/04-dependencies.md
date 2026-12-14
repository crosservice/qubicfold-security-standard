# 04 — Dependency validation and re-validation (`SEC-34..37`)

Admission before anything new is installed, re-validation on a schedule and on events, lockfile integrity, and the bias toward fewer dependencies.

---

**SEC-34 MUST — A new dependency passes an admission check before it is installed.**
Assistants suggest packages that don't exist (attackers register those names: "slopsquatting") or that are a letter
away from the real one (typosquatting). Before `pnpm add` / `pip install` of anything new, run
`python <this skill>/scripts/dep_check.py <name>` and check:
1. **It is the intended package:** the name matches the project's documentation exactly, the registry entry links to
   the expected repository, and the publisher is the known org or maintainer.
2. **It is established:** first published at least 90 days ago and in real use (weekly downloads in the thousands),
   or a reason is written down.
3. **The version is old enough:** at least the `minimumReleaseAge` window (app `EDGE-34`), so a hijacked release has time
   to be caught.
4. **It doesn't run code at install** (`preinstall`/`install`/`postinstall`), or it joins the build-script allowlist
   with a reason (app `EDGE-34`).
5. **No open advisory** for the version, no deprecation notice, an acceptable license, recent maintenance.
6. **It is worth it:** not a few lines you could write, not a duplicate of something already in the tree or in the
   platform (`node:crypto`, `fetch`, `structuredClone`).
The PR that adds it says which checks it passed. The same admission applies to GitHub Actions, Docker base images,
MCP servers, Claude Code plugins and skills, and VS Code extensions used on the project. Who suggested the package
changes nothing: a name or an upgrade command printed by a build, a CLI or another package's output gets the same
check as one an assistant suggested (`SEC-29`).
*Verify:* `dep_check.py` output for every dependency added in the PR, pasted in the PR or ledger note; `BLOCK` results
don't merge.

**SEC-35 MUST — Every dependency is re-validated on a schedule and on events.** A package that was clean when added
isn't clean forever.

| When | What |
|---|---|
| Every install | `--frozen-lockfile`, cooldown, build allowlist (app `EDGE-30`, app `EDGE-34`) |
| Every deploy | `pnpm audit --prod --audit-level high` (or `osv-scanner`) on the exact sha being deployed; High/Critical blocks unless a `docs/security/` note accepts it |
| Weekly | audit + `osv-scanner --lockfile`, image scan, `check_floors.py` (app `OPS-19`, app `OPS-30`, app `EDGE-33`) |
| Monthly | stack floors review (`docs/review.md`); banned-host list for `SEC-25` |
| Quarterly | re-justify every direct dependency; remove unused ones (`knip`, `depcheck`); re-run `dep_check.py` on direct dependencies to catch owner changes, deprecations and archived repos |
| On event | a new advisory or KEV entry (`SEC-30`); a maintainer or ownership change, deprecation or archived repo on a dependency; a domain or CDN changing hands (`SEC-25`); a major version bump (treat as a new admission, `SEC-34`) |

*Verify:* the weekly lane log, the deploy log's audit line, and a quarterly entry in the ledger or the review issue.

**SEC-36 MUST — The lockfile can only fetch from the registry you chose.** `.npmrc` pins the registry; every
`resolved`/`tarball` URL in the lockfile points at it (a URL to any other host, a git commit or a raw tarball is a
finding unless allowlisted with a reason); lockfile changes are reviewed like code (app `EDGE-34`); `npm audit signatures`
(or pnpm's equivalent) passes where packages carry provenance.
*Why:* a lockfile edit that swaps one `resolved` URL ships attacker code while `package.json` looks untouched.
*Verify:* `security_scan.py` checks every lockfile URL.

**SEC-37 SHOULD — Fewer dependencies.** Prefer the platform and the standard library; a dependency that saves ten lines
costs a supply-chain entry point for its whole life. app `IAM-27`'s JOSE-free `id_token` check is the model.
