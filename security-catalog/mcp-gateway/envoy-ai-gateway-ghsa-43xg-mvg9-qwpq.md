---
id: GHSA-43xg-mvg9-qwpq
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-09-26
severity: high
cvss: 7.5
affected: 0.4.0 to 0.7.0
fixed: "1.0.0"
class: denial of service (unbounded body)
relevance: medium
summary: "The MCP proxy read entire POST bodies into memory before any checks."
---

# GHSA-43xg-mvg9-qwpq: Unbounded MCP POST Body Memory Exhaustion in Envoy AI Gateway

## What happened
The handler called io.ReadAll on the request body with no limit, so a large POST could exhaust the gateway's memory.

## Relevance to nauth
nauth streams proxied bodies, but its own endpoints take Bytes (register, token in src/gateway/oauth.rs). A body limit of 64 KiB (`endpoints::BODY_LIMIT`) applies there and to the admin routes.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-43xg-mvg9-qwpq
