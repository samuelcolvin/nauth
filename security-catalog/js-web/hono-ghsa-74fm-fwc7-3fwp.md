---
id: GHSA-74fm-fwc7-3fwp
project: Hono
category: js-web
published: 2026-11-11
severity: medium
cvss: 5.3 (CVSS v3)
affected: hono >= 4.13.11, <= 4.13.17
fixed: hono 4.13.18
class: auth bypass
relevance: high
summary: "`serveStatic` with `allowPercentInPath` still decodes the path a second time, bypassing middleware on static paths"
---

# GHSA-74fm-fwc7-3fwp: `serveStatic` with `allowPercentInPath` still decodes the path a second time, bypassing middleware on static paths

## What happened
serveStatic has an opt-in option, allowPercentInPath, for serving files whose names contain a literal %. With it enabled, the check added for GHSA-5r4p-p66f-jhc7 that rejects a path containing % is skipped, and the path is decoded a second time. A crafted request can be routed as one path and served as another, so middleware mounted on a static prefix does not run for a file under that prefix.

## Relevance to nauth
nauth refuses, with a 400, paths that contain encoded slashes, dots or backslashes, raw backslashes, control characters, empty segments (`//`) or `.`/`..` segments, and it never rewrites a path (src/path.rs), so most path-confusion payloads of this kind never reach the upstream. It does not normalize case or Unicode, and it forwards a `;` path parameter unchanged unless it follows a dot segment (`..;` is refused), so variants that rely on those still pass through to the app. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorization the app enforces in this framework layer is still exposed to every signed-in user. nauth's own equivalent is the `open:` entries of `site.access` (src/access.rs): `open:/docs/*` matches only at a segment boundary, while `open:/docs*` matches every path that starts with that text, `/docs-private` included.

## References
- https://github.com/honojs/hono/security/advisories/GHSA-74fm-fwc7-3fwp
- https://github.com/advisories/GHSA-74fm-fwc7-3fwp
