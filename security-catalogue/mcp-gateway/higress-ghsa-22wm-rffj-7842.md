---
id: GHSA-22wm-rffj-7842
project: Higress
category: mcp-gateway
published: 2026-11-06
severity: medium
cvss: unknown
affected: ">= 2.0.0, <= 2.2.3"
fixed: "2.2.4"
class: fail-open on malformed input
relevance: medium
summary: "The Go jwt-auth plugin panicked on a malformed Cookie header and failed open."
---

# GHSA-22wm-rffj-7842: jwt-auth (Go implementation) panics on malformed Cookie header and fails open

## What happened
When reading the token from cookies, a cookie segment without = caused an index out of range panic, and the plugin's failure mode let the request through unauthenticated.

## Relevance to nauth
nauth parses cookies in src/headers.rs (session_cookie uses split_once and skips malformed pairs). Confirm a panic anywhere in request handling results in an error response, never a forwarded request.

## References
- https://github.com/higress-group/higress/security/advisories/GHSA-22wm-rffj-7842
