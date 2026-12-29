---
id: GHSA-fc93-c74h-77mv
project: Hono (@hono/node-server)
category: js-web
published: 2026-12-15
severity: low
cvss: 3.7 (CVSS v3)
affected: "@hono/node-server < 2.1.13; @hono/node-server < 1.19.20"
fixed: "@hono/node-server 2.1.13; @hono/node-server 1.19.20"
class: other
relevance: low
summary: "Errors raised while writing a response are sent to the client in the 500 response body"
---

# GHSA-fc93-c74h-77mv: Errors raised while writing a response are sent to the client in the 500 response body

## What happened
When an error occurs while @hono/node-server writes a response, it logs the error and sends 500 Internal Server Error. The body of that response contained the message of the error. When the body stream of a response fails before its first chunk is sent, for example because a streaming handler throws at its start, the message of the application's own error reached the client.

## Relevance to nauth
This bug is inside the application framework or library; nauth in front neither introduces nor fixes it, apart from limiting non-public routes to signed-in users.

## References
- https://github.com/honojs/node-server/security/advisories/GHSA-fc93-c74h-77mv
- https://github.com/advisories/GHSA-fc93-c74h-77mv
