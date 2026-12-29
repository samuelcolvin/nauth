---
id: GHSA-cqcx-fqf2-6364
project: Koa (@koa/router)
category: js-web
published: 2026-12-16
severity: high
cvss: unknown
affected: "@koa/router < 15.7.2"
fixed: "@koa/router 15.7.2"
class: auth bypass
relevance: high
summary: "Router middleware can be skipped by a prefix, a route path, the case or the encoding of a request (authorization bypass)"
---

# GHSA-cqcx-fqf2-6364: Router middleware can be skipped by a prefix, a route path, the case or the encoding of a request (authorization bypass)

## What happened
Middleware added with router.use() can be skipped while the route still matches and its handler runs. An application that uses such middleware for authentication or authorization serves those routes to anyone. The middleware is skipped: 1. router.use(fn) under a prefix or mount path with an optional group (/api{/v1}), a wildcard (/api/*tenant) or a regular expression character (/a$b). Versions 13.0.1 and 14.0.0 to 15.7.1.

## Relevance to nauth
nauth answers 400 to any request whose Host or `:authority` is not `site.host` (src/server.rs `route`) and sets `X-Forwarded-Host`/`X-Forwarded-Proto` from config, which removes Host-header-driven variants before they reach the app. nauth refuses, with a 400, paths that contain encoded slashes, dots or backslashes, raw backslashes, control characters, empty segments (`//`) or `.`/`..` segments, and it never rewrites a path (src/path.rs), so most path-confusion payloads of this kind never reach the upstream. It does not normalise case or Unicode, and it forwards a `;` path parameter unchanged unless it follows a dot segment (`..;` is refused), so variants that rely on those still pass through to the app. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorisation the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/koajs/router/security/advisories/GHSA-cqcx-fqf2-6364
- https://github.com/advisories/GHSA-cqcx-fqf2-6364
