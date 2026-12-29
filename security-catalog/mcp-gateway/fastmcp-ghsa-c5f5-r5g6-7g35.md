---
id: GHSA-c5f5-r5g6-7g35
project: FastMCP
category: mcp-gateway
published: 2026-12-15
severity: high
cvss: 7.4
affected: "< 1.19.0"
fixed: "1.19.0"
class: credential leak to server-chosen authorization server
relevance: low
summary: "fastmcp-ts sent a pre-registered client secret to whatever authorization server the MCP server advertised."
---

# GHSA-c5f5-r5g6-7g35: fastmcp-ts: unpinned pre-registered clientSecret sent to a server-directed authorization server

## What happened
The client providers took a pre-registered client id and secret without binding them to an issuer, so a malicious MCP server could point discovery at its own authorization server and receive the secret.

## Relevance to nauth
Client-side issue. nauth's protected resource metadata names only its own origin as authorization server; nauth issues no client secrets to dynamic clients (token_endpoint_auth_method none).

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-c5f5-r5g6-7g35
