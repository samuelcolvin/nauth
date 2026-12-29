---
id: GHSA-vqqp-x5qm-5qp4
project: FastMCP
category: mcp-gateway
published: 2026-10-20
severity: medium
cvss: 5.9
affected: fastmcp >= 4.0.0a1, < 4.1.2; fastmcp-slim >= 4.0.0a1, < 4.1.2
fixed: fastmcp 4.1.2; fastmcp-slim 4.1.2
class: credential leak to server-chosen authorization server
relevance: low
summary: "M2M OAuth client providers had no issuer binding, so a client secret could be sent to an authorization server an attacker advertised."
---

# GHSA-vqqp-x5qm-5qp4: fastmcp MCP client wrappers construct M2M OAuth providers without issuer binding — client secret redirectable to attacker-advertised authorization server

## What happened
Client credentials and private-key JWT providers discovered the authorization server from the MCP server and sent credentials there, without a way to pin the expected issuer.

## Relevance to nauth
Client-side issue. nauth's client-credentials clients authenticate to nauth itself only.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-vqqp-x5qm-5qp4
