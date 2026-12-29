---
id: GHSA-cchm-8w92-5fj8
project: 1MCP agent
category: mcp-gateway
published: 2026-11-18
severity: critical
cvss: 10
affected: "@1mcp/agent >= 0.20.2, <= 0.39.8; @1mcp/agent >= 0.40.0-beta.0, <= 0.40.0-beta.2"
fixed: "@1mcp/agent 0.39.9; @1mcp/agent unknown"
class: insecure default (exposed, unauthenticated)
relevance: medium
summary: "Older repository Docker Compose files published an unauthenticated MCP service on all host interfaces."
---

# GHSA-cchm-8w92-5fj8: Repository Docker Compose configuration exposed unauthenticated MCP on all host interfaces

## What happened
The Compose file mapped the service port on every interface with authentication off, exposing all configured MCP capabilities to the network.

## Relevance to nauth
Check nauth's Docker and example configs do not expose the upstream port directly; only nauth's port should be published.

## References
- https://github.com/1mcp-app/agent/security/advisories/GHSA-cchm-8w92-5fj8
