---
id: GHSA-qvjc-pw7p-hvg5
project: FastMCP
category: mcp-gateway
published: 2026-10-16
severity: medium
cvss: unknown
affected: fastmcp < 3.4.8; fastmcp >= 4.0.0, < 4.0.11
fixed: fastmcp 3.4.8; fastmcp 4.0.11
class: header and credential override
relevance: low
summary: "OpenAPI components forwarded undeclared header, cookie and query arguments, letting clients override configured upstream credentials."
---

# GHSA-qvjc-pw7p-hvg5: OpenAPI components forward undeclared header, cookie, and query arguments, letting clients override configured upstream credentials

## What happened
The OpenAPI request builder passed caller arguments that the spec did not declare into the upstream request, so a client could replace the Authorization header or other credentials the operator configured.

## Relevance to nauth
nauth does not translate MCP calls into REST requests; it forwards the client's request unchanged. Not applicable.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-qvjc-pw7p-hvg5
