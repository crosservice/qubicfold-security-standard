# <CVE-ID or GHSA-ID>: <one-line name of the flaw>

Save as `docs/security/<CVE-ID>.md` in each affected repo (`EDGE-31`, `SEC-32`). Internal: this file describes exposure.

| | |
|---|---|
| Advisory | <link to the vendor's own advisory, not a blog> |
| Affects | <package or image> <vulnerable range>; fixed in <version(s)> |
| Published / reached us | <YYYY-MM-DD> / <YYYY-MM-DD> |
| KEV listed · public exploit · EPSS | <yes/no> · <yes/no> · <score, date> |
| Verdict (`SEC-32`) | <exposed / present but not reachable / not affected>, per deployment if they differ |
| Triage row (`SEC-31`) | <KEV or pre-auth critical / reachable high / medium / low or unreachable> |
| Deadline | mitigate by <date>, fixed and deployed by <date> |
| Fleet record | <the real path of the profile folder or the instructions file; by default `cve-profiles/<CVE-ID>/`> (if more than one repo is affected). Check the path exists before saving this note. |

## Exposure

Which code paths reach the vulnerable code in this repo, and whether they do before or after authentication. Name the
files. "Not reachable" needs the same evidence as "reachable": the path, and why an attacker can't get to it.

What is running, for each deployment (`SEC-32`): is it running, what answers from outside, and the version on the box
(the package and its patch level, not the repo's pin). Include anything installed outside a repo pin (a distro package)
and any other site served by the same server.

## Fix

What changed: version bump (lockfile line), override (with the condition that retires it, `EDGE-30`), config change,
or code change. Commit and release.

## Compensating control (while unfixed, or as defence in depth)

Proxy rule, feature flag off, `inflate: false`, network block. Remove it, or say why it stays, once the fix ships.

A "not reachable" verdict names the control here, and says what may remove it (`SEC-31`). A "feature off" control is
applied in the repo's config source (the template the deploy renders) as well as on the box, with the commit named.

## Evidence

A command whose output differs between patched and unpatched, run against the **running** thing (container, host
install, public URL), not a version string (`EDGE-31`):

```
<command>
<output on the deployed box, with date and environment>
```

Where the only such command would be the exploit (memory corruption, a crash), no proof of concept is run against a
live box (SP-01). Give all three instead, each with its command and output:

1. The feature that reaches the flaw is off, as seen from outside.
2. The vendor's or distro's changelog for the installed package names the CVE.
3. The running binary is the new one (restarted after the install, not only reloaded).

## Status

| Environment | Verdict | Fixed version | Deployed | Verified by |
|---|---|---|---|---|
| DEV | | | | |
| PROD | | | | |
