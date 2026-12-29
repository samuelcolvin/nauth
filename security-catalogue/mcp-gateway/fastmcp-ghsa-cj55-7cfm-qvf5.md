---
id: GHSA-cj55-7cfm-qvf5
project: FastMCP
category: mcp-gateway
published: 2026-12-02
severity: medium
cvss: 5.3
affected: fastmcp >= 3.0.0rc1, < 3.4.12; fastmcp-slim >= 3.3.0b1, < 3.4.12; fastmcp >= 4.0.0a1, < 4.2.1; fastmcp-slim >= 4.0.0a1, < 4.2.1
fixed: fastmcp 3.4.12; fastmcp-slim 3.4.12; fastmcp 4.2.1; fastmcp-slim 4.2.1
class: credential leak to server-chosen authorization server
relevance: low
summary: "The interactive OAuth client sent a pre-registered client_secret to the authorization server chosen by the MCP server."
---

# GHSA-cj55-7cfm-qvf5: Interactive `OAuth` client sends a pre-registered `client_secret` to the authorization server chosen by the MCP server (sibling of GHSA-vqqp-x5qm-5qp4)

## What happened
After GHSA-vqqp-x5qm-5qp4 was fixed for machine-to-machine providers, the interactive OAuth class still accepted a pre-registered secret without issuer binding, so a malicious server could collect it.

## Relevance to nauth
Client-side issue; not applicable to nauth.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-cj55-7cfm-qvf5
