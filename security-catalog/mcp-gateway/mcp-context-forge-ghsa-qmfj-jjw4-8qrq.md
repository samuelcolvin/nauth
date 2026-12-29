---
id: GHSA-qmfj-jjw4-8qrq
project: IBM ContextForge MCP Gateway
category: mcp-gateway
published: 2026-09-07
severity: high
cvss: 8.1
affected: "<= 1.0.6"
fixed: v1.0.7
class: broken object-level authorization
relevance: low
summary: "The admin A2A agent edit route did not check ownership, letting any holder of a2a.update take over another team's agent."
---

# GHSA-qmfj-jjw4-8qrq: Cross-team A2A agent takeover via missing ownership check in the admin edit route (POST /admin/a2a/{agent_id}/edit)

## What happened
An authenticated user with the common update permission could edit any A2A agent by id, reassigning ownership and redirecting its endpoint URL to an attacker server, which then received the traffic and credentials meant for the original agent.

## Relevance to nauth
nauth has no multi-tenant objects; per-user authorization is left to the application. Low relevance.

## References
- https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-qmfj-jjw4-8qrq
