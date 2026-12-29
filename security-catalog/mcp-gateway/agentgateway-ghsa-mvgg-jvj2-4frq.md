---
id: GHSA-mvgg-jvj2-4frq
project: agentgateway
category: mcp-gateway
published: 2026-07-27
severity: high
cvss: 8.1
affected: "<v1.4.0"
fixed: v1.4.0
class: session confusion / authorization bypass
relevance: medium
summary: "Reusing an MCP session id on a route to a different backend combined the old backend connection with the new route's authorization policy."
---

# GHSA-mvgg-jvj2-4frq: Stateful MCP sessions can cross routes and overwrite the authorization policy

## What happened
A session id established on a route with permissive authorization could be replayed on a route with stricter policy (or vice versa), and the gateway used the original backend connection under the wrong route's authorization, effectively bypassing it.

## Relevance to nauth
nauth does not create or track MCP sessions; it passes Mcp-Session-Id through and signs a fresh identity JWT on every request, so the upstream can bind a session to the JWT sub. Since nauth fronts one application, there are no per-route policies to mix. Document that the application should reject a session id presented with a different sub.

## References
- https://github.com/agentgateway/agentgateway/security/advisories/GHSA-mvgg-jvj2-4frq
