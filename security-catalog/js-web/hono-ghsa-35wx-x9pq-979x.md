---
id: GHSA-35wx-x9pq-979x
project: Hono
category: js-web
published: 2026-12-14
severity: medium
cvss: 5.3 (CVSS v3)
affected: hono < 4.13.27
fixed: hono 4.13.27
class: auth bypass
relevance: high
summary: "`app.mount()` with a trailing `/*` can forward a path that bypasses middleware scoped inside the mount prefix"
---

# GHSA-35wx-x9pq-979x: `app.mount()` with a trailing `/*` can forward a path that bypasses middleware scoped inside the mount prefix

## What happened
app.mount() with a mount path that ends in /* removed one path segment too many before forwarding the request to the mounted application. A crafted request could reach a route of the mounted application that the outer application protects with path-scoped middleware. This case was not covered by the fix for GHSA-4m76-xfj5-7975.

## Relevance to nauth
nauth does not normalise case or Unicode, and forwards a `;` path parameter unchanged unless it follows a dot segment (src/path.rs), so this payload would pass through it unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorisation the app enforces in this framework layer is still exposed to every signed-in user. nauth's own equivalent is the `open:` entries of `site.access` (src/access.rs): `open:/docs/*` matches only at a segment boundary, while `open:/docs*` matches every path that starts with that text, `/docs-private` included.

## References
- https://github.com/honojs/hono/security/advisories/GHSA-35wx-x9pq-979x
- https://github.com/advisories/GHSA-35wx-x9pq-979x
