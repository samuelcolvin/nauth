---
id: GHSA-v2xw-v38h-4hcm
project: Hono (@hono/node-server)
category: js-web
published: 2026-12-15
severity: medium
cvss: 5.9 (CVSS v3)
affected: "@hono/node-server < 2.1.13; @hono/node-server < 1.19.20"
fixed: "@hono/node-server 2.1.13; @hono/node-server 1.19.20"
class: path traversal / file disclosure
relevance: low
summary: "serveStatic without a root resolves request paths from the file system root, allowing files outside the working directory to be read"
---

# GHSA-v2xw-v38h-4hcm: serveStatic without a root resolves request paths from the file system root, allowing files outside the working directory to be read

## What happened
When serveStatic of @hono/node-server was used without a root option, or with an empty one, the path taken from the request was resolved from the root of the file system instead of the current working directory. If the middleware is mounted on *, a request for the absolute path of a file on the server returned that file.

## Relevance to nauth
This bug is inside the application framework or library; nauth in front neither introduces nor fixes it, apart from limiting non-public routes to signed-in users.

## References
- https://github.com/honojs/node-server/security/advisories/GHSA-v2xw-v38h-4hcm
- https://github.com/advisories/GHSA-v2xw-v38h-4hcm
