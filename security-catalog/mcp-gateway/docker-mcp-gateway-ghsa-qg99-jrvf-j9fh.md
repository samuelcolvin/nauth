---
id: GHSA-qg99-jrvf-j9fh
project: Docker MCP Gateway
category: mcp-gateway
published: 2026-10-13
severity: medium
cvss: 6.3
affected: ">=v0.43.1"
fixed: v0.44.1
class: tool name spoofing
relevance: low
summary: "Case-variant tool names from a downstream server could impersonate the gateway's reserved control tools."
---

# GHSA-qg99-jrvf-j9fh: Case-variant tool names bypass reserved-name collision checks

## What happened
The gateway checked downstream tool names against its reserved management tool names with a case-sensitive comparison. An enabled but untrusted MCP server could publish a tool whose name differed only in case, so clients and models saw a look-alike of a gateway control-plane tool.

## Relevance to nauth
nauth does not aggregate or rename MCP tools; it forwards the application's MCP traffic as-is, so there is no tool namespace to collide. No action needed.

## References
- https://github.com/docker/mcp-gateway/security/advisories/GHSA-qg99-jrvf-j9fh
