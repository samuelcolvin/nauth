---
id: GHSA-g592-h77r-4jj6
project: kgateway
category: mcp-gateway
published: 2026-12-17
severity: medium
cvss: 5.9
affected: github.com/kgateway-dev/kgateway/v2 >= 2.5.0, <= 2.5.2; github.com/kgateway-dev/kgateway/v2 >= 2.4.0, <= 2.4.8
fixed: github.com/kgateway-dev/kgateway/v2 2.5.3; github.com/kgateway-dev/kgateway/v2 2.4.9
class: header spoofing via JSON body
relevance: low
summary: "When parsing bodies as JSON, top-level fields could overwrite the values returned by header() and get_cookie()."
---

# GHSA-g592-h77r-4jj6: Rusformation: JSON body parsing allows clients to forge values returned by `header()`, `request_header()` and `get_cookie()` 

## What happened
Fields of a JSON request body were copied into the template context after internal state, so a client could name a field after an internal variable and make templates believe a header or cookie had a forged value.

## Relevance to nauth
nauth never derives identity from the body. Not applicable.

## References
- https://github.com/kgateway-dev/kgateway/security/advisories/GHSA-g592-h77r-4jj6
