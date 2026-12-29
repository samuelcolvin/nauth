---
id: GHSA-4g8q-x826-x59j
project: Hono
category: js-web
published: 2026-12-14
severity: medium
cvss: 5.3 (CVSS v3)
affected: hono >= 5.0.0, < 5.0.3; hono < 4.13.27
fixed: hono 5.0.3; hono 4.13.27
class: auth bypass
relevance: high
summary: "TrieRouter does not match a constrained parameter followed by a trailing slash, leading to middleware bypass"
---

# GHSA-4g8q-x826-x59j: TrieRouter does not match a constrained parameter followed by a trailing slash, leading to middleware bypass

## What happened
TrieRouter did not match a route that ends with a constrained path parameter and a trailing slash, when the regular expression of the parameter can match a slash. As a result, middleware registered on such a route did not run, while a wider route handled the request.

## Relevance to nauth
nauth does not strip framework-internal request headers (only hop-by-hop, `Authorization`, `Nauth-Jwt-Assertion`, `traceparent`/`tracestate`, forwarding headers and its own cookies, see src/headers.rs `to_upstream`), so a header-based trigger passes through it unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorization the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/honojs/hono/security/advisories/GHSA-4g8q-x826-x59j
- https://github.com/advisories/GHSA-4g8q-x826-x59j
