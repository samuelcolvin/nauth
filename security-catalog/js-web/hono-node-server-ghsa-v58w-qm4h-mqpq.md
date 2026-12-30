---
id: GHSA-v58w-qm4h-mqpq
project: Hono (@hono/node-server)
category: js-web
published: 2026-12-15
severity: medium
cvss: 5.3 (CVSS v3)
affected: "@hono/node-server >= 2.0.0, < 2.1.13"
fixed: "@hono/node-server 2.1.13"
class: DoS
relevance: medium
summary: "Rejected WebSocket upgrade requests leave the response body open, leading to file descriptor exhaustion"
---

# GHSA-v58w-qm4h-mqpq: Rejected WebSocket upgrade requests leave the response body open, leading to file descriptor exhaustion

## What happened
When the websocket option is enabled, an Upgrade request is passed to the Hono application, and the response it returns is used only for its status and headers. When the application did not upgrade the request, @hono/node-server wrote that status and those headers but never read or canceled the response body. A body backed by an open file, such as a static file of 64 KiB or more served by serveStatic, kept its file descriptor open.

## Relevance to nauth
With `upstream.websockets` on, nauth proxies WebSocket upgrades by splicing the two upgraded connections (src/gateway/proxy.rs `splice`), so the same handling questions (Origin, failed or rejected upgrades, half-open sockets) apply to its own upgrade path. Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/honojs/node-server/security/advisories/GHSA-v58w-qm4h-mqpq
- https://github.com/advisories/GHSA-v58w-qm4h-mqpq
