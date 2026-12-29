---
id: GHSA-28j3-9x3h-556f
project: LiteLLM
category: mcp-gateway
published: 2026-11-23
severity: medium
cvss: 5.3
affected: ">= 1.81.9, < 1.89.0"
fixed: "1.89.0"
class: information disclosure
relevance: low
summary: "The unauthenticated /public/mcp_hub endpoint listed every MCP server by default."
---

# GHSA-28j3-9x3h-556f: Unauthenticated /public/mcp_hub lists every MCP server by default

## What happened
Starting in 1.81.9 the public hub listing included all MCP servers, not only those marked available on the public internet, exposing internal server names and details.

## Relevance to nauth
nauth's public endpoints are the OAuth metadata documents and JWKS. Check they reveal nothing about the upstream beyond the site URL.

## References
- https://github.com/BerriAI/litellm/security/advisories/GHSA-28j3-9x3h-556f
