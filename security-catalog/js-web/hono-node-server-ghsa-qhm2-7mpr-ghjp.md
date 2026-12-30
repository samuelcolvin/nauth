---
id: GHSA-qhm2-7mpr-ghjp
project: Hono (@hono/node-server)
category: js-web
published: 2026-11-20
severity: medium
cvss: 5.3 (CVSS v3)
affected: "@hono/node-server >= 2.0.0, < 2.1.11"
fixed: "@hono/node-server 2.1.11"
class: DoS
relevance: medium
summary: "Unhandled `ECONNRESET` on a non-WebSocket `Upgrade` request crashes the process when WebSocket support is enabled"
---

# GHSA-qhm2-7mpr-ghjp: Unhandled `ECONNRESET` on a non-WebSocket `Upgrade` request crashes the process when WebSocket support is enabled

## What happened
When the websocket option is enabled, @hono/node-server receives every HTTP Upgrade request on the server. For a request whose Upgrade header names a protocol other than websocket, the socket had no error listener. If the client resets the TCP connection at that point, the resulting error is emitted as an unhandled 'error' event and the process terminates.

## Relevance to nauth
With `upstream.websockets` on, nauth proxies WebSocket upgrades by splicing the two upgraded connections (src/gateway/proxy.rs `splice`), so the same handling questions (Origin, failed or rejected upgrades, half-open sockets) apply to its own upgrade path. Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/honojs/node-server/security/advisories/GHSA-qhm2-7mpr-ghjp
- https://github.com/advisories/GHSA-qhm2-7mpr-ghjp
