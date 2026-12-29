---
id: GHSA-99m8-cq7v-gw4g
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-11-06
severity: medium
cvss: 5.9
affected: ">= 0.5.0, <= 1.2.0"
fixed: "1.2.1"
class: denial of service
relevance: low
summary: "Malformed 2xx backend responses crashed the external processor through nil dereferences."
---

# GHSA-99m8-cq7v-gw4g: Malformed 2xx backend responses crash the extproc process (nil pointer dereferences in response handling)

## What happened
Several response-handling paths dereferenced fields of a successful upstream response without checking for nil, so a response with missing or null fields crashed the processor.

## Relevance to nauth
nauth does not parse upstream bodies. Low relevance.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-99m8-cq7v-gw4g
