---
id: GHSA-wwv5-g3v4-889x
project: tornado
category: python-web
published: 2026-09-01
severity: low
cvss: 2.3
affected: ">= 6.5.5, < 6.5.8"
fixed: "6.5.8"
class: cookie attribute injection
relevance: low
summary: "Tornado: Incomplete fix for CVE-2026-35536: cookie attribute injection re-opened via the legacy case-insensitive `**kwargs` path in `set_cookie`"
---

# GHSA-wwv5-g3v4-889x: Tornado: Incomplete fix for CVE-2026-35536: cookie attribute injection re-opened via the legacy case-insensitive `**kwargs` path in `set_cookie`

## What happened
The CVE-2026-35536 fix validated only lowercase keyword arguments to set_cookie; the legacy case-insensitive **kwargs path still wrote attacker-supplied values into cookie attributes.

## Relevance to nauth
Upstream response-header issue. nauth passes upstream Set-Cookie through but removes any that set nauth's own __Host-nauth cookies, which limits the impact on nauth sessions.

## References
- https://github.com/advisories/GHSA-wwv5-g3v4-889x
- https://github.com/tornadoweb/tornado/security/advisories/GHSA-wwv5-g3v4-889x
- https://github.com/tornadoweb/tornado/pull/3704
- https://github.com/tornadoweb/tornado/pull/3706
- https://github.com/tornadoweb/tornado/commit/6ef836e43e1278530041376adb32504daa977b91
- https://github.com/tornadoweb/tornado/commit/da284767eae8e1f0484f123b8c3225f6465b09c7
- https://github.com/tornadoweb/tornado/releases/tag/v6.5.8
