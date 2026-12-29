---
id: GHSA-3hv7-mjh2-fv65
project: tornado
category: python-web
published: 2026-09-30
severity: medium
cvss: 5.3
affected: "<= 6.5.8"
fixed: "6.5.9"
class: DoS (query argument count)
relevance: medium
summary: "Tornado: Unbounded query-string argument count allows event-loop-stalling DoS"
---

# GHSA-3hv7-mjh2-fv65: Tornado: Unbounded query-string argument count allows event-loop-stalling DoS

## What happened
Tornado parsed the query string without a field count limit, so a long query made of separators produced huge numbers of fields and stalled the event loop.

## Relevance to nauth
nauth bounds the request target as part of limits.header_bytes (src/server.rs check_framing), which caps query string size and so limits this attack through nauth.

## References
- https://github.com/advisories/GHSA-3hv7-mjh2-fv65
- https://github.com/tornadoweb/tornado/security/advisories/GHSA-3hv7-mjh2-fv65
- https://github.com/tornadoweb/tornado/pull/3719
- https://github.com/tornadoweb/tornado/commit/03945136ea9746eccf61caf88edae39642e59c93
- https://github.com/tornadoweb/tornado/commit/8a61dd6005f42733015160f3c23a2bcffe200542
- https://github.com/tornadoweb/tornado/releases/tag/v6.5.9
