---
id: GHSA-mhwf-w6q6-q58w
project: Hono
category: js-web
published: 2026-11-26
severity: medium
cvss: 5.3 (CVSS v3)
affected: hono < 4.13.23; hono >= 5.0.0-rc.0, <= 5.0.0-rc.1
fixed: hono 4.13.23; hono unknown
class: other
relevance: low
summary: "`getPath()` drops the first path segment when the request URL has no scheme and host, leading to path confusion on Bun"
---

# GHSA-mhwf-w6q6-q58w: `getPath()` drops the first path segment when the request URL has no scheme and host, leading to path confusion on Bun

## What happened
getPath() assumed that the URL of a request always has a scheme and a host. On Bun, the URL of a request without a usable Host header has only the path. For such a request, Hono dropped the first segment of the path before routing. As a result, a request could reach a route that a reverse proxy in front of the application blocks by path.

## Relevance to nauth
This bug is inside the application framework or library; nauth in front neither introduces nor fixes it, apart from limiting non-public routes to signed-in users.

## References
- https://github.com/honojs/hono/security/advisories/GHSA-mhwf-w6q6-q58w
- https://github.com/advisories/GHSA-mhwf-w6q6-q58w
