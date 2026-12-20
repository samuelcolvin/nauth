---
id: GHSA-hmqx-f27x-7xgw
project: MCP Registry
category: mcp-oauth-jwt
published: 2026-11-27
severity: medium
cvss: 4.3
affected: github.com/modelcontextprotocol/registry >= 1.3.9, < 1.8.8
fixed: github.com/modelcontextprotocol/registry 1.8.8
class: other
relevance: low
summary: "A registry listing could block another publisher from listing the same remote endpoint"
---

# GHSA-hmqx-f27x-7xgw: A registry listing could block another publisher from listing the same remote endpoint

## What happened
The MCP Registry advisory "A registry listing could block another publisher from listing the same remote endpoint" was published on 2026-11-27. An authenticated publisher could list a remote endpoint under its own server name. Global URL uniqueness then prevented the endpoint operator from publishing that URL under a different, independently authorized server name. The affected operation was registration of the endpoint in the catalog. The endpoint itself remained under its operator’s control. Versions >= 1.3.9, < 1.8.8 are affected by this cross-namespace lockout. Upgrade to v1.8.8 or later. Affected: github.com/modelcontextprotocol/registry >= 1.3.9, < 1.8.8. Fixed: github.com/modelcontextprotocol/registry 1.8.8.

## Relevance to nauth
No matching code path in nauth was identified; recorded for completeness of the MCP/OAuth ecosystem review.

## References
- https://github.com/advisories/GHSA-hmqx-f27x-7xgw
- https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-hmqx-f27x-7xgw
