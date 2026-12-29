---
id: GHSA-7hv4-jgp9-mgx2
project: agentgateway
category: mcp-gateway
published: 2026-10-27
severity: medium
cvss: 5.4
affected: "<v1.7.0"
fixed: v1.7.0
class: session confusion
relevance: low
summary: "Reusing an MCP session id on another route combined the original backend connection with the new route's guardrails."
---

# GHSA-7hv4-jgp9-mgx2: Stateful MCP sessions can cross routes and overwrite the `mcpGuardrails`

## What happened
A session id created on one route could be presented on a route targeting a different backend; the gateway reused the original backend connection but applied the other route's guardrail policy, letting callers escape the intended guardrails.

## Relevance to nauth
nauth does not create or track MCP sessions; it passes Mcp-Session-Id through and signs a fresh identity JWT on every request, so the upstream can bind a session to the JWT sub. Since nauth fronts one application, there are no per-route policies to mix. Document that the application should reject a session id presented with a different sub.

## References
- https://github.com/agentgateway/agentgateway/security/advisories/GHSA-7hv4-jgp9-mgx2
