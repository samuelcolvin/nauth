---
id: GHSA-39xr-fv37-m88f
project: FastMCP
category: mcp-gateway
published: 2026-12-15
severity: medium
cvss: 5.9
affected: fastmcp >= 4.0.0a1, < 4.2.10; fastmcp-slim >= 4.0.0a1, < 4.2.10
fixed: fastmcp 4.2.10; fastmcp-slim 4.2.10
class: parameter injection
relevance: low
summary: "OpenAPI object parameters let an MCP client override query parameters and cookies the operator pinned on the HTTP client, such as a tenant id."
---

# GHSA-39xr-fv37-m88f: OpenAPI object parameters let an MCP client override tenant and other values pinned on the HTTP client

## What happened
FastMCP's OpenAPI provider merged caller-supplied object arguments into the upstream request after the operator's fixed values, so a client could replace a pinned tenant id or other scoping parameter.

## Relevance to nauth
nauth does not translate MCP calls into REST requests; it forwards the client's request unchanged. Not applicable.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-39xr-fv37-m88f
