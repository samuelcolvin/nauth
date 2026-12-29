---
id: GHSA-57qx-69p6-3w3g
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-10-31
severity: high
cvss: 7.6
affected: ">= v0.8.0, <= v0.26.3"
fixed: v0.27.0
class: SSRF via OAuth metadata
relevance: low
summary: "Token exchange and refresh went to the token endpoint a remote MCP server advertised, without outbound network protections."
---

# GHSA-57qx-69p6-3w3g: SSRF via OAuth token endpoint

## What happened
Obot sent OAuth token requests to whatever token endpoint the remote server's metadata named, bypassing its SSRF guard, so a malicious server could make Obot send requests to internal hosts.

## Relevance to nauth
nauth is not an OAuth client of arbitrary servers; its token exchanges go to fixed Google and GitHub endpoints. Not applicable.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-57qx-69p6-3w3g
