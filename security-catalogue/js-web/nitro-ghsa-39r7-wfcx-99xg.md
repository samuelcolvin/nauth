---
id: GHSA-39r7-wfcx-99xg
project: Nitro (Nuxt server)
category: js-web
published: 2026-11-02
severity: medium
cvss: 4.8 (CVSS v3)
affected: nitropack < 2.13.6
fixed: nitropack 2.13.6
class: cache poisoning / cache confusion
relevance: medium
summary: "Cached event handlers might share entries across HTTP methods or replay per-user `Set-Cookie` headers"
---

# GHSA-39r7-wfcx-99xg: Cached event handlers might share entries across HTTP methods or replay per-user `Set-Cookie` headers

## What happened
The route cache in nitropack 2.x (defineCachedEventHandler, also used for the cache, swr and isr route rules) did not take the HTTP method into account. It also stored and replayed per-user response headers. As a result: 1. A POST (or any other method) to a cached URL could store its response under the same key a later GET reads.

## Relevance to nauth
nauth does not cache responses, but a shared cache or CDN placed in front of nauth could store authenticated responses if the app marks them cacheable, so the app's `Cache-Control`/`Vary` behaviour still matters. nauth does not strip framework-internal request headers (only hop-by-hop, `Authorization`, `Nauth-Jwt-Assertion`, `traceparent`/`tracestate`, forwarding headers and its own cookies, see src/headers.rs `to_upstream`), so a header-based trigger passes through it unchanged.

## References
- https://github.com/nitrojs/nitro/security/advisories/GHSA-39r7-wfcx-99xg
- https://github.com/advisories/GHSA-39r7-wfcx-99xg
