---
id: GHSA-g68v-xwhh-ccp5
project: Nitro (Nuxt server)
category: js-web
published: 2026-10-29
severity: medium
cvss: 4.8 (CVSS v3)
affected: nitro >= 3.0.0-0, <= 3.0.260903-beta
fixed: nitro v3.0.261029-rc
class: auth bypass
relevance: high
summary: "Global and route-scoped middleware is skipped for routes matched by a `cache`/`swr` route rule"
---

# GHSA-g68v-xwhh-ccp5: Global and route-scoped middleware is skipped for routes matched by a `cache`/`swr` route rule

## What happened
Non-GET requests to a route that a cache or swr route rule matches skip global middleware (middleware/) and route-scoped middleware (handlers with middleware: true). If that middleware does authentication, mutating handlers can be reached without it. Nitro v2 (nitropack) is not affected.

## Relevance to nauth
The trigger is an ordinary-looking request that nauth's path checks (src/path.rs) accept and forward unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorisation the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/nitrojs/nitro/security/advisories/GHSA-g68v-xwhh-ccp5
- https://github.com/advisories/GHSA-g68v-xwhh-ccp5
