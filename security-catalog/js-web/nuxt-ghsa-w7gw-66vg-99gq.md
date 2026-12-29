---
id: GHSA-w7gw-66vg-99gq
project: Nuxt
category: js-web
published: 2026-10-16
severity: low
cvss: 3.7 (CVSS v3)
affected: nuxt >= 4.6.0 < 4.6.2; @nuxt/nitro-server >= 4.6.0 < 4.6.2
fixed: nuxt 4.6.2; @nuxt/nitro-server 4.6.2
class: path traversal / file disclosure
relevance: low
summary: "`getRouterParam` from `nuxt/server` can return a different param from the one h3 matched when the path contains `%3F`"
---

# GHSA-w7gw-66vg-99gq: `getRouterParam` from `nuxt/server` can return a different param from the one h3 matched when the path contains `%3F`

## What happened
getRouterParam and getRouterParams from nuxt/server return the route params that h3 matched, with their original percent-encoding preserved. To do so, they line up the raw request URL with the decoded path h3 routed on. When a path segment contained an encoded question mark (%3F), h3 routed on the decoded path only up to that ?, but the raw URL was not cut at the same point. The helpers then read params from the wrong segments, so they could return a different value from the one h3 matched in event.context.params.

## Relevance to nauth
nauth refuses, with a 400, paths that contain encoded slashes, dots or backslashes, raw backslashes, control characters, empty segments (`//`) or `.`/`..` segments, and it never rewrites a path (src/path.rs), so most path-confusion payloads of this kind never reach the upstream.

## References
- https://github.com/nuxt/nuxt/security/advisories/GHSA-w7gw-66vg-99gq
- https://github.com/advisories/GHSA-w7gw-66vg-99gq
