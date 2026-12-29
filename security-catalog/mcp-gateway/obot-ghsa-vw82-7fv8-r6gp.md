---
id: GHSA-vw82-7fv8-r6gp
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-05-08
severity: critical
cvss: 9.6
affected: "<= 0.21.0"
fixed: v0.21.1
class: authorization bypass
relevance: medium
summary: "The /mcp-connect/{id} gateway endpoint did not enforce access control rules, so any user with a server id could use it."
---

# GHSA-vw82-7fv8-r6gp: Authorization bypass in /mcp-connect/{id} allows any authenticated user to use any registered MCP server

## What happened
Any authenticated Obot user who knew an MCP server id could connect through the gateway, regardless of the access rules for that server.

## Relevance to nauth
nauth fronts a single application, so the per-server check does not arise, but it shows the need for authorization on every proxied path.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-vw82-7fv8-r6gp
