---
id: GHSA-c6v4-qj2h-f748
project: tornado
category: python-web
published: 2026-10-22
severity: low
cvss: unknown
affected: "<6.6"
fixed: "6.6.0"
class: cookie attribute injection
relevance: low
summary: "Cookie attribute injection via the max_age argument to set_cookie"
---

# GHSA-c6v4-qj2h-f748: Cookie attribute injection via the max_age argument to set_cookie

## What happened
set_cookie did not validate max_age, so an attacker-influenced string could add Path, Domain or Secure attributes to the cookie.

## Relevance to nauth
Upstream response-header issue; nauth only filters Set-Cookie for its own cookie names.

## References
- https://github.com/tornadoweb/tornado/security/advisories/GHSA-c6v4-qj2h-f748
