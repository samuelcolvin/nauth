---
id: GHSA-pqx8-96w4-q4w8
project: NestJS
category: js-web
published: 2026-11-12
severity: high
cvss: unknown
affected: "@nestjs/websockets >= 12.0.0, < 12.5.0; @nestjs/websockets >= 11.0.0, < 11.2.10; @nestjs/platform-socket.io >= 12.0.0, < 12.5.0; @nestjs/platform-socket.io >= 11.0.0, < 11.2.10"
fixed: "@nestjs/websockets 12.5.0; @nestjs/websockets 11.2.10; @nestjs/platform-socket.io 12.5.0; @nestjs/platform-socket.io 11.2.10"
class: DoS
relevance: medium
summary: "Process crash via Socket.IO error replies that echo a message's binary data"
---

# GHSA-pqx8-96w4-q4w8: Process crash via Socket.IO error replies that echo a message's binary data

## What happened
By default, the WebSocket exception filter includes the data of the message that failed in its error reply. With the Socket.IO adapter, a crafted message with binary data could make that reply far larger than the message itself, and sending it could exhaust memory or terminate the process.

## Relevance to nauth
With `upstream.websockets` on, nauth proxies WebSocket upgrades by splicing the two upgraded connections (src/gateway/proxy.rs `splice`), so the same handling questions (Origin, failed or rejected upgrades, half-open sockets) apply to its own upgrade path. Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/nestjs/nest/security/advisories/GHSA-pqx8-96w4-q4w8
- https://github.com/advisories/GHSA-pqx8-96w4-q4w8
