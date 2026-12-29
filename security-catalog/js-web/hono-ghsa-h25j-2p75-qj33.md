---
id: GHSA-h25j-2p75-qj33
project: Hono
category: js-web
published: 2026-11-11
severity: medium
cvss: 5.3 (CVSS v3)
affected: hono >= 4.13.16, <= 4.13.17
fixed: hono 4.13.18
class: auth bypass
relevance: high
summary: "`mount()` and `app.mount()` forward a wrong path when a custom `getPath` adds a prefix, bypassing middleware scoped inside the mount prefix"
---

# GHSA-h25j-2p75-qj33: `mount()` and `app.mount()` forward a wrong path when a custom `getPath` adds a prefix, bypassing middleware scoped inside the mount prefix

## What happened
The fix for GHSA-4m76-xfj5-7975 in 4.13.16 made mount() and app.mount() remove the mount prefix from the raw request path by counting the segments of the routed path. When a custom getPath adds a prefix to the routed path, for example the host name for host-based routing, the routed path has more segments than the raw path, and one segment too many is removed. The mounted application then receives a different path from the one the outer application routed and protected.

## Relevance to nauth
nauth answers 400 to any request whose Host or `:authority` is not `site.host` (src/server.rs `route`) and sets `X-Forwarded-Host`/`X-Forwarded-Proto` from config, which removes Host-header-driven variants before they reach the app. The trigger is an ordinary-looking request that nauth's path checks (src/path.rs) accept and forward unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorization the app enforces in this framework layer is still exposed to every signed-in user. nauth's own equivalent is the `open:` entries of `site.access` (src/access.rs): `open:/docs/*` matches only at a segment boundary, while `open:/docs*` matches every path that starts with that text, `/docs-private` included.

## References
- https://github.com/honojs/hono/security/advisories/GHSA-h25j-2p75-qj33
- https://github.com/advisories/GHSA-h25j-2p75-qj33
