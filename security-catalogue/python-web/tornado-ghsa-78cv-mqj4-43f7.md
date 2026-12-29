---
id: GHSA-78cv-mqj4-43f7
project: tornado
category: python-web
published: 2026-03-11
severity: medium
cvss: 5.4
affected: "<= 6.5.4"
fixed: "6.5.5"
class: cookie attribute injection
relevance: low
summary: "Tornado has incomplete validation of cookie attributes"
---

# GHSA-78cv-mqj4-43f7: Tornado has incomplete validation of cookie attributes

## What happened
set_cookie did not fully validate domain, path and samesite; semicolons were allowed and could inject other cookie attributes.

## Relevance to nauth
Same as CVE-2026-35536: an upstream response issue; nauth filters only Set-Cookie for its own cookie names.

## References
- https://github.com/advisories/GHSA-78cv-mqj4-43f7
- https://github.com/tornadoweb/tornado/security/advisories/GHSA-78cv-mqj4-43f7
- https://github.com/tornadoweb/tornado/commit/24a2d96ea115f663b223887deb0060f13974c104
- https://github.com/tornadoweb/tornado/releases/tag/v6.5.5
