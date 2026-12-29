---
id: GHSA-qm3r-hhvc-62cp
project: agentgateway
category: mcp-gateway
published: 2026-10-27
severity: medium
cvss: 5.3
affected: "<v1.7.0"
fixed: v1.7.0
class: authorization bypass (parser differential)
relevance: low
summary: "MCP requests with an invalid JSON-RPC id skipped mcpAuthorization but were still forwarded and executed by permissive servers."
---

# GHSA-qm3r-hhvc-62cp: Invalid MCP tool call ID can bypasses mcpAuthorization

## What happened
Requests whose id was not a valid JSON-RPC id were not treated as tool calls by the gateway, so tool-level authorization policies were not applied, but the request was still forwarded and lenient backends executed it.

## Relevance to nauth
nauth does not authorize individual MCP methods or tools; authorization is the application's job. Low relevance.

## References
- https://github.com/agentgateway/agentgateway/security/advisories/GHSA-qm3r-hhvc-62cp
