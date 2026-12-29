---
id: GHSA-vpwj-rpc9-pr89
project: Hono (@hono/node-server)
category: js-web
published: 2026-12-15
severity: medium
cvss: 4.8 (CVSS v3)
affected: "@hono/node-server < 2.1.13; @hono/node-server < 1.19.20"
fixed: "@hono/node-server 2.1.13; @hono/node-server 1.19.20"
class: other
relevance: low
summary: "serveStatic sends a file that grows while it is served past its Content-Length, letting a pooling proxy deliver the extra bytes to other clients"
---

# GHSA-vpwj-rpc9-pr89: serveStatic sends a file that grows while it is served past its Content-Length, letting a pooling proxy deliver the extra bytes to other clients

## What happened
serveStatic of @hono/node-server set Content-Length from the size of the file when it was checked, and then sent the file until its end. If the file grew in between, more bytes than announced were written to the connection. A reverse proxy that reuses connections treats the extra bytes as the start of the next response on that connection, which it then delivers to another client.

## Relevance to nauth
This bug is inside the application framework or library; nauth in front neither introduces nor fixes it, apart from limiting non-public routes to signed-in users.

## References
- https://github.com/honojs/node-server/security/advisories/GHSA-vpwj-rpc9-pr89
- https://github.com/advisories/GHSA-vpwj-rpc9-pr89
