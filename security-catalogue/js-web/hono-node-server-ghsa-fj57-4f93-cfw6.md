---
id: GHSA-fj57-4f93-cfw6
project: Hono (@hono/node-server)
category: js-web
published: 2026-11-11
severity: medium
cvss: 5.3 (CVSS v3)
affected: "@hono/node-server >= 2.1.3, < 2.1.7"
fixed: "@hono/node-server 2.1.7"
class: auth bypass
relevance: high
summary: "`serveStatic` with `allowPercentInPath` decodes the request path a second time, leading to bypass of middleware on static paths"
---

# GHSA-fj57-4f93-cfw6: `serveStatic` with `allowPercentInPath` decodes the request path a second time, leading to bypass of middleware on static paths

## What happened
serveStatic has an opt-in option, allowPercentInPath, for serving files whose names contain a literal %. With it enabled, the check added for GHSA-rmxm-3fg6-px4f that rejects a path containing % is skipped, and the path is decoded a second time. A crafted request can be routed as one path and served as another, so middleware mounted on a static prefix does not run for a file under that prefix.

## Relevance to nauth
nauth refuses, with a 400, paths that contain encoded slashes, dots or backslashes, raw backslashes, control characters, empty segments (`//`) or `.`/`..` segments, and it never rewrites a path (src/path.rs), so most path-confusion payloads of this kind never reach the upstream. It does not normalise case or Unicode, and it forwards a `;` path parameter unchanged unless it follows a dot segment (`..;` is refused), so variants that rely on those still pass through to the app. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorisation the app enforces in this framework layer is still exposed to every signed-in user. nauth's own equivalent is the `open:` entries of `site.access` (src/access.rs): `open:/docs/*` matches only at a segment boundary, while `open:/docs*` matches every path that starts with that text, `/docs-private` included.

## References
- https://github.com/honojs/node-server/security/advisories/GHSA-fj57-4f93-cfw6
- https://github.com/advisories/GHSA-fj57-4f93-cfw6
