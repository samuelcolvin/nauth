---
id: GHSA-865q-jmwq-g7g3
project: agentgateway
category: mcp-gateway
published: 2026-12-01
severity: low
cvss: unknown
affected: "<v1.8.0"
fixed: unknown
class: request smuggling via h2c upgrade
relevance: high
summary: "agentgateway forwarded Upgrade: h2c to backends, so a non-compliant backend could turn the connection into a tunnel that bypassed route policies."
---

# GHSA-865q-jmwq-g7g3: h2c upgrade requests can tunnel past route policies with malformed backends

## What happened
Any Upgrade header, including h2c, was passed to the backend. If the backend accepted the h2c upgrade, the client got a raw HTTP/2 connection to it, and subsequent requests on that connection skipped the gateway's per-request routing and policy checks.

## Relevance to nauth
Directly relevant: with `upstream.websockets` on, nauth passes a WebSocket upgrade and splices connections after a 101 (src/gateway/proxy.rs splice); `headers::is_websocket_upgrade` accepts only `Upgrade: websocket`, and any other Upgrade is removed as a hop-by-hop header. This matters because after the splice nauth no longer authenticates individual requests; the 60 s recheck only covers credential validity.

## References
- https://github.com/agentgateway/agentgateway/security/advisories/GHSA-865q-jmwq-g7g3
