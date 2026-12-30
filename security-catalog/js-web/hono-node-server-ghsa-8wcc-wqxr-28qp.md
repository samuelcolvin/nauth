---
id: GHSA-8wcc-wqxr-28qp
project: Hono (@hono/node-server)
category: js-web
published: 2026-11-20
severity: medium
cvss: 5.3 (CVSS v3)
affected: "@hono/node-server >= 2.0.0, < 2.1.10"
fixed: "@hono/node-server 2.1.10"
class: DoS
relevance: medium
summary: "WebSocket upgrade listener leaves non-WebSocket `Upgrade` requests open, leading to socket exhaustion"
---

# GHSA-8wcc-wqxr-28qp: WebSocket upgrade listener leaves non-WebSocket `Upgrade` requests open, leading to socket exhaustion

## What happened
When the websocket option is enabled, @hono/node-server handles every HTTP Upgrade request on the server. A request whose Upgrade header names a protocol other than websocket is ignored: no response is written and the socket is not closed, so the connection stays open until the client closes it.

## Relevance to nauth
With `upstream.websockets` on, nauth proxies WebSocket upgrades by splicing the two upgraded connections (src/gateway/proxy.rs `splice`), so the same handling questions (Origin, failed or rejected upgrades, half-open sockets) apply to its own upgrade path. Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/honojs/node-server/security/advisories/GHSA-8wcc-wqxr-28qp
- https://github.com/advisories/GHSA-8wcc-wqxr-28qp
