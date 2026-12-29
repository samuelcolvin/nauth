---
id: GHSA-gghm-86rw-mm23
project: agentgateway
category: mcp-gateway
published: 2026-12-01
severity: medium
cvss: 4.2
affected: "<v1.8.0"
fixed: v1.8.0
class: session confusion
relevance: low
summary: "A stateful MCP session reused across routes could keep the backend credentials of the route where it was created."
---

# GHSA-gghm-86rw-mm23: Stateful MCP sessions can retain backend credentials across routes

## What happened
Two routes sharing an MCP backend could use different backend policies, such as different injected credentials. Reusing a session id on the second route carried the first route's backend credentials over, giving the caller access it should not have on that route.

## Relevance to nauth
nauth does not create or track MCP sessions; it passes Mcp-Session-Id through and signs a fresh identity JWT on every request, so the upstream can bind a session to the JWT sub. Since nauth fronts one application, there are no per-route policies to mix. Document that the application should reject a session id presented with a different sub.

## References
- https://github.com/agentgateway/agentgateway/security/advisories/GHSA-gghm-86rw-mm23
