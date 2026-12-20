---
id: GHSA-865q-jmwq-g7g3
project: agentgateway
category: mcp-gateway
published: 2026-12-01
severity: low
cvss: unknown
affected: <v1.8.0
fixed: unknown
class: request smuggling via h2c upgrade
relevance: high
summary: "agentgateway forwarded Upgrade: h2c to backends, so a non-compliant backend could turn the connection into a tunnel that bypassed route policies."
---

# GHSA-865q-jmwq-g7g3: h2c upgrade requests can tunnel past route policies with malformed backends

## What happened
Any Upgrade header, including h2c, was passed to the backend. If the backend accepted the h2c upgrade, the client got a raw HTTP/2 connection to it, and subsequent requests on that connection skipped the gateway's per-request routing and policy checks.

## Relevance to nauth
Directly relevant: nauth supports upgrades for WebSocket and splices connections after a 101 (src/proxy.rs splice, src/headers.rs upgrade_protocol keeps any Upgrade value). Check that nauth only forwards Upgrade: websocket and refuses h2c (and other protocols), since after the splice nauth no longer authenticates individual requests; the 60 s recheck only covers credential validity.

## References
- https://github.com/agentgateway/agentgateway/security/advisories/GHSA-865q-jmwq-g7g3
