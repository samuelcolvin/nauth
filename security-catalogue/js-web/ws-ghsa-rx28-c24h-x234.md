---
id: GHSA-rx28-c24h-x234
project: ws
category: js-web
published: 2026-12-09
severity: high
cvss: 7.5 (CVSS v3)
affected: ws < 5.2.9, >= 6.0.0 < 6.2.8, >= 7.0.0 < 7.5.15, >= 8.0.0 < 8.23.2
fixed: ws 5.2.9, 6.2.8, 7.5.15, 8.23.2
class: DoS
relevance: low
summary: "Memory exhaustion DoS via retained backing buffers"
---

# GHSA-rx28-c24h-x234: Memory exhaustion DoS via retained backing buffers

## What happened
A peer can send an incomplete message in fragments and force the other peer to retain a larger backing buffer for each fragment, of which only a few bytes count toward maxPayload, keeping those buffers alive until the message completes or memory is exhausted.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/websockets/ws/security/advisories/GHSA-rx28-c24h-x234
- https://github.com/advisories/GHSA-rx28-c24h-x234
