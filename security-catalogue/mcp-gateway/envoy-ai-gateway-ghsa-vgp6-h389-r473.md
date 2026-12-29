---
id: GHSA-vgp6-h389-r473
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-09-26
severity: medium
cvss: 5.3
affected: 0.5.0 to 0.7.0
fixed: "1.0.0"
class: denial of service
relevance: low
summary: "An upstream-controlled SSE index caused unbounded slice allocation."
---

# GHSA-vgp6-h389-r473: Upstream-controlled SSE index drives unbounded make([]Block, idx+1)

## What happened
With tracing on, an index taken from upstream SSE events was used to size a slice, so a malicious or compromised backend could make the gateway allocate huge amounts of memory.

## Relevance to nauth
nauth passes SSE through without parsing events. Not applicable.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-vgp6-h389-r473
