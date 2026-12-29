---
id: GHSA-hwrm-wv28-r44f
project: Higress
category: mcp-gateway
published: 2026-11-30
severity: high
cvss: unknown
affected: "<= 2.2.5"
fixed: "2.2.6"
class: missing authentication
relevance: low
summary: "The built-in database MCP server loaded without authentication, allowing arbitrary SQL."
---

# GHSA-hwrm-wv28-r44f: golang-filter MCP server "database" (gorm) loads without authentication, allowing unauthenticated arbitrary SQL execution

## What happened
When an operator enabled the golang-filter database MCP server, it served tool calls without any authentication, so unauthenticated clients could run SQL with the configured database account.

## Relevance to nauth
nauth puts authentication in front of everything that is not explicitly public. Relevance is the reminder that each exposed MCP endpoint needs an auth gate; check public path configuration cannot accidentally expose /mcp.

## References
- https://github.com/higress-group/higress/security/advisories/GHSA-hwrm-wv28-r44f
