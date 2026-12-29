---
id: GHSA-2vv2-chgx-hvvc
project: Hono (@hono/node-server)
category: js-web
published: 2026-12-15
severity: medium
cvss: 5.3 (CVSS v3)
affected: "@hono/node-server < 2.1.13; @hono/node-server < 1.19.20"
fixed: "@hono/node-server 2.1.13; @hono/node-server 1.19.20"
class: DoS
relevance: medium
summary: "Invalid response header value crashes the process when the response is returned synchronously"
---

# GHSA-2vv2-chgx-hvvc: Invalid response header value crashes the process when the response is returned synchronously

## What happened
When an application returns a response synchronously, @hono/node-server writes it without awaiting the result. If Node.js rejects a header value while the response is written, the error is not caught, and the process exits on the unhandled rejection. Node.js rejects some control characters that the Headers class accepts, so an application that copies a request value into a response header, for example a redirect target taken from the query string, can be terminated by a single request.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/honojs/node-server/security/advisories/GHSA-2vv2-chgx-hvvc
- https://github.com/advisories/GHSA-2vv2-chgx-hvvc
