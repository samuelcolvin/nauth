---
id: GHSA-w7p6-25gg-jppr
project: ws
category: js-web
published: 2026-12-09
severity: high
cvss: 7.5 (CVSS v3)
affected: ws >= 5.0.0 < 5.2.9, >= 6.0.0 < 6.2.8, >= 7.0.0 < 7.5.15, >= 8.0.0 < 8.23.2
fixed: ws 5.2.9, 6.2.8, 7.5.15, 8.23.2
class: DoS
relevance: medium
summary: "DoS via uncaught TypeError when parsing WebSocket frames"
---

# GHSA-w7p6-25gg-jppr: DoS via uncaught TypeError when parsing WebSocket frames

## What happened
A peer can crash the other peer's process by sending properly timed frames that trigger a bug resulting in an uncaught TypeError.

## Relevance to nauth
With `upstream.websockets` on, nauth proxies WebSocket upgrades by splicing the two upgraded connections (src/gateway/proxy.rs `splice`), so the same handling questions (Origin, failed or rejected upgrades, half-open sockets) apply to its own upgrade path. Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/websockets/ws/security/advisories/GHSA-w7p6-25gg-jppr
- https://github.com/advisories/GHSA-w7p6-25gg-jppr
