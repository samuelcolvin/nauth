---
id: GHSA-j4wm-g2pr-wg42
project: Koa (@koa/router)
category: js-web
published: 2026-11-24
severity: medium
cvss: unknown
affected: "@koa/router >= 15.5.0, <= 15.7.0"
fixed: "@koa/router 15.7.1"
class: information disclosure
relevance: low
summary: "Pathless router middleware silently dropped when router.prefix() replaces an existing prefix"
---

# GHSA-j4wm-g2pr-wg42: Pathless router middleware silently dropped when router.prefix() replaces an existing prefix

## What happened
When router.prefix() is called on a router that already has a prefix (from the constructor or an earlier prefix() call), routes move to the new prefix but pathless middleware (router.use(mw), router.use('', mw)) does not. The middleware ends up under a doubled prefix that no request matches, while the routes stay reachable. Authentication or authorization middleware registered this way stops running for every route on the router, with no error or warning. Affects 15.5.0 - 15.7.0.

## Relevance to nauth
This bug is inside the application framework or library; nauth in front neither introduces nor fixes it, apart from limiting non-public routes to signed-in users.

## References
- https://github.com/koajs/router/security/advisories/GHSA-j4wm-g2pr-wg42
- https://github.com/advisories/GHSA-j4wm-g2pr-wg42
