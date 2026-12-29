---
id: GHSA-pr6h-vr44-xq8j
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-06-22
severity: medium
cvss: 5.3
affected: "<= v0.22.1"
fixed: v0.23.0
class: missing authentication
relevance: low
summary: "Enabling registry auth did not protect the MCP Registry endpoints under /v0.1/."
---

# GHSA-pr6h-vr44-xq8j: MCP Registry API readable without authentication

## What happened
With OBOT_SERVER_ENABLE_REGISTRY_AUTH=true set, the registry endpoints were still readable without authentication.

## Relevance to nauth
Check that nauth's public path list is the only way to skip auth and that no route is public by omission.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-pr6h-vr44-xq8j
