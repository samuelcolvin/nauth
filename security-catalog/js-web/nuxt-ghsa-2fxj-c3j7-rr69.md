---
id: GHSA-2fxj-c3j7-rr69
project: Nuxt
category: js-web
published: 2026-10-27
severity: low
cvss: 3.7 (CVSS v3)
affected: nuxt >= 3.11.0 < 4.6.3
fixed: nuxt 4.6.3
class: auth bypass
relevance: high
summary: "Server island endpoint does not apply `redirect` route rules to `.server.vue` pages"
---

# GHSA-2fxj-c3j7-rr69: Server island endpoint does not apply `redirect` route rules to `.server.vue` pages

## What happened
A .server.vue page is also rendered as a server island at /nuxt_island/page_ _ .json. Nitro applies routeRules to the request path, which for an island request is the /nuxt_island/... path rather than the page path, so a redirect route rule configured for the page is not applied to its island. A client can request the page island directly and receive the server-rendered HTML of a page whose direct route redirects. The island hash is derived from the component name, props and context.

## Relevance to nauth
nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorization the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/nuxt/nuxt/security/advisories/GHSA-2fxj-c3j7-rr69
- https://github.com/advisories/GHSA-2fxj-c3j7-rr69
