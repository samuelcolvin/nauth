---
id: GHSA-h7hp-2f8r-9g9c
project: agentgateway
category: mcp-gateway
published: 2026-10-02
severity: medium
cvss: 4.9
affected: "<v1.6.0"
fixed: v1.6.0
class: parameter injection
relevance: low
summary: "The earlier fix for MCP-to-OpenAPI parameter sanitization was incomplete."
---

# GHSA-h7hp-2f8r-9g9c: Incomplete parameter sanitization in MCP to OpenAPI conversion

## What happened
When translating MCP tool calls into OpenAPI requests, some path, query or header values were still not sanitized after the fix for GHSA-v2x6-wwfw-r2rq, so tool arguments could alter the backend request.

## Relevance to nauth
nauth does not translate MCP into REST calls. Not applicable.

## References
- https://github.com/agentgateway/agentgateway/security/advisories/GHSA-h7hp-2f8r-9g9c
