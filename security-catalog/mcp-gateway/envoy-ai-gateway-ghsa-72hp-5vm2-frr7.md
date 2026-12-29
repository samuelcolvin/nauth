---
id: GHSA-72hp-5vm2-frr7
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-11-06
severity: medium
cvss: 6.8
affected: "= 1.2.0"
fixed: "1.2.1"
class: session confusion / authorization bypass
relevance: medium
summary: "An MCP session created on an OAuth-protected route could be resumed through another route that did not validate tokens."
---

# GHSA-72hp-5vm2-frr7: Cross-route MCP session reuse bypasses per-tool JWT authorization

## What happened
The proxy restored the original route from the session id without checking that the request arrived on that route, so a session from a protected route could be used through an unprotected one, bypassing per-tool JWT authorization.

## Relevance to nauth
nauth does not create or track MCP sessions; it passes Mcp-Session-Id through and signs a fresh identity JWT on every request, so the upstream can bind a session to the JWT sub. Since nauth fronts one application, there are no per-route policies to mix. Document that the application should reject a session id presented with a different sub.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-72hp-5vm2-frr7
