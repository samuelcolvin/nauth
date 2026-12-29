---
id: GHSA-78g3-5m3v-3pq3
project: Koa (@koa/router)
category: js-web
published: 2026-11-24
severity: critical
cvss: unknown
affected: "@koa/router >= 14.0.0, <= 15.7.0"
fixed: "@koa/router 15.7.1"
class: auth bypass
relevance: high
summary: "Authentication bypass: pathless router.use() middleware matches case-sensitively on prefixed routers while routes do not"
---

# GHSA-78g3-5m3v-3pq3: Authentication bypass: pathless router.use() middleware matches case-sensitively on prefixed routers while routes do not

## What happened
Middleware registered with a pathless router.use(mw) is compiled into a case-sensitive regex once the router has a prefix, but routes are matched case-insensitively by default. Changing the case of any part of the request path (/API/secret instead of /api/secret) still reaches the route handler but skips the middleware. Authentication, authorisation, CSRF, tenant-isolation or rate-limiting middleware registered this way can be bypassed on every route of the router by a remote, unauthenticated attacker. Nothing errors and nothing is logged.

## Relevance to nauth
nauth does not normalise case or Unicode, and forwards a `;` path parameter unchanged unless it follows a dot segment (src/path.rs), so this payload would pass through it unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorisation the app enforces in this framework layer is still exposed to every signed-in user. nauth's own equivalent is the `open:` entries of `site.access` (src/access.rs): `open:/docs/*` matches only at a segment boundary, while `open:/docs*` matches every path that starts with that text, `/docs-private` included.

## References
- https://github.com/koajs/router/security/advisories/GHSA-78g3-5m3v-3pq3
- https://github.com/advisories/GHSA-78g3-5m3v-3pq3
