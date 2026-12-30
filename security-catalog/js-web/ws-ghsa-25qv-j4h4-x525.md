---
id: GHSA-25qv-j4h4-x525
project: ws
category: js-web
published: 2026-12-18
severity: high
cvss: 7.5 (CVSS v3)
affected: ws >= 2.0.0 < 5.2.10, >= 6.0.0 < 6.2.9, >= 7.0.0 < 7.5.16, >= 8.0.0 < 8.23.4
fixed: ws 5.2.10, 6.2.9, 7.5.16, 8.23.4
class: DoS
relevance: medium
summary: "DoS via event loop blocking when parsing WebSocket frames"
---

# GHSA-25qv-j4h4-x525: DoS via event loop blocking when parsing WebSocket frames

## What happened
The event loop of a receiving peer can be blocked for multiple seconds by another peer by exploiting quadratic time complexity when processing a large number of tiny buffered chunks. The attack is easier to carry out over TLS because TLS records are decrypted and surfaced individually as chunks to the application layer regardless of TCP coalescing, allowing a large volume of tiny chunks (such as single-byte chunks) to be delivered reliably, though it can also be triggered over plain TCP, where it is impractical. Stalling the event loop is a denial of service.

## Relevance to nauth
With `upstream.websockets` on, nauth proxies WebSocket upgrades by splicing the two upgraded connections (src/gateway/proxy.rs `splice`), so the same handling questions (Origin, failed or rejected upgrades, half-open sockets) apply to its own upgrade path. Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/websockets/ws/security/advisories/GHSA-25qv-j4h4-x525
- https://github.com/advisories/GHSA-25qv-j4h4-x525
