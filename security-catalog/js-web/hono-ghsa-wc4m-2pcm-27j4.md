---
id: GHSA-wc4m-2pcm-27j4
project: Hono
category: js-web
published: 2026-12-14
severity: medium
cvss: 5.3 (CVSS v3)
affected: hono >= 3.2.0, < 4.13.27
fixed: hono 4.13.27
class: auth bypass
relevance: high
summary: "LinearRouter does not try a longer match of a constrained parameter, leading to middleware bypass in `hono/quick`"
---

# GHSA-wc4m-2pcm-27j4: LinearRouter does not try a longer match of a constrained parameter, leading to middleware bypass in `hono/quick`

## What happened
LinearRouter tried the regular expression of a constrained path parameter only once. When the first match was shorter than the path segment, the route did not match, even if a longer match was possible. As a result, middleware registered on such a route did not run, while a wider route handled the request.

## Relevance to nauth
nauth does not strip framework-internal request headers (only hop-by-hop, `Authorization`, `Nauth-Jwt-Assertion`, `traceparent`/`tracestate`, forwarding headers and its own cookies, see src/headers.rs `to_upstream`), so a header-based trigger passes through it unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorisation the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/honojs/hono/security/advisories/GHSA-wc4m-2pcm-27j4
- https://github.com/advisories/GHSA-wc4m-2pcm-27j4
