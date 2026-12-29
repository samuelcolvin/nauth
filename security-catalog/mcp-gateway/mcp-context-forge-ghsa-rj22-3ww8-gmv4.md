---
id: GHSA-rj22-3ww8-gmv4
project: IBM ContextForge MCP Gateway
category: mcp-gateway
published: 2026-08-25
severity: medium
cvss: unknown
affected: v1.0.0-RC2
fixed: v1.0.6
class: broken access control
relevance: low
summary: "The team join approval flow checked ownership of one team but approved requests for another."
---

# GHSA-rj22-3ww8-gmv4: Broken Acess Control in Team Join Approval Flow

## What happened
Approval required the caller to own the team in the path, but the code loaded the join request without checking it belonged to that team, so an owner of any team could approve joins into other teams.

## Relevance to nauth
nauth has no teams. Not applicable.

## References
- https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-rj22-3ww8-gmv4
