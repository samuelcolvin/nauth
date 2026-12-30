---
id: GHSA-v7w6-2782-mvq5
project: Hono (@hono/node-server)
category: js-web
published: 2026-12-15
severity: medium
cvss: 5.3 (CVSS v3)
affected: "@hono/node-server >= 2.0.0, < 2.1.13"
fixed: "@hono/node-server 2.1.13"
class: DoS
relevance: medium
summary: "Rejected Upgrade requests leave the socket half-open, leading to socket exhaustion"
---

# GHSA-v7w6-2782-mvq5: Rejected Upgrade requests leave the socket half-open, leading to socket exhaustion

## What happened
When the websocket option is enabled, @hono/node-server answers an Upgrade request that it does not upgrade, such as one for another protocol or for a route without a WebSocket handler, and then closes its side of the socket. It only half-closed the socket, and nothing reads from it afterwards. A client that sends more data and then closes its own side leaves the socket open on the server for good.

## Relevance to nauth
With `upstream.websockets` on, nauth proxies WebSocket upgrades by splicing the two upgraded connections (src/gateway/proxy.rs `splice`), so the same handling questions (Origin, failed or rejected upgrades, half-open sockets) apply to its own upgrade path. Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/honojs/node-server/security/advisories/GHSA-v7w6-2782-mvq5
- https://github.com/advisories/GHSA-v7w6-2782-mvq5
