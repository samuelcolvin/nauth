---
id: GHSA-586x-c76g-h528
project: Hono
category: js-web
published: 2026-11-26
severity: medium
cvss: 5.3 (CVSS v3)
affected: hono >= 4.5.0, < 4.13.23; hono >= 5.0.0-rc.0, <= 5.0.0-rc.1
fixed: hono 4.13.23; hono unknown
class: auth bypass
relevance: high
summary: "TrieRouter matches a path that only starts or ends with an alternative of a constrained parameter, leading to middleware bypass in `except()`"
---

# GHSA-586x-c76g-h528: TrieRouter matches a path that only starts or ends with an alternative of a constrained parameter, leading to middleware bypass in `except()`

## What happened
TrieRouter did not group the regular expression of a constrained path parameter. When the expression had an alternation, a path that only started or ended with one of the alternatives also matched. As a result, except() in hono/combine could skip a middleware for paths that the application did not mean to exclude.

## Relevance to nauth
nauth does not strip framework-internal request headers (only hop-by-hop, `Authorization`, `Nauth-Jwt-Assertion`, `traceparent`/`tracestate`, forwarding headers and its own cookies, see src/headers.rs `to_upstream`), so a header-based trigger passes through it unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorisation the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/honojs/hono/security/advisories/GHSA-586x-c76g-h528
- https://github.com/advisories/GHSA-586x-c76g-h528
