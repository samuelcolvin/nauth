---
id: GHSA-m25w-q28w-j8fp
project: NestJS
category: js-web
published: 2026-11-12
severity: high
cvss: unknown
affected: "@nestjs/platform-ws >= 12.0.0, < 12.5.0; @nestjs/platform-ws < 11.2.10"
fixed: "@nestjs/platform-ws 12.5.0; @nestjs/platform-ws 11.2.10"
class: DoS
relevance: medium
summary: "Process crash via a large WebSocket message to a WsAdapter gateway"
---

# GHSA-m25w-q28w-j8fp: Process crash via a large WebSocket message to a WsAdapter gateway

## What happened
WsAdapter accepted client messages of up to 100 MiB, the ws library's default, and parsed each message whole before any handler or guard ran. A single large message from any client that could open a connection could exhaust the heap and terminate the process.

## Relevance to nauth
With `upstream.websockets` on, nauth proxies WebSocket upgrades by splicing the two upgraded connections (src/gateway/proxy.rs `splice`), so the same handling questions (Origin, failed or rejected upgrades, half-open sockets) apply to its own upgrade path. Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/nestjs/nest/security/advisories/GHSA-m25w-q28w-j8fp
- https://github.com/advisories/GHSA-m25w-q28w-j8fp
