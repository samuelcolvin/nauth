---
id: GHSA-p8hg-wgxh-3m7x
project: LiteLLM
category: mcp-gateway
published: 2026-12-18
severity: high
cvss: 7.5
affected: litellm < 1.108.33; litellm >= 1.109.0, < 1.112.9; litellm >= 1.113.0, < 1.113.7; litellm >= 1.114.0, < 1.114.1
fixed: litellm 1.108.33; litellm 1.112.9; litellm 1.113.7; litellm 1.114.1
class: SSRF via OAuth metadata discovery
relevance: medium
summary: "OAuth endpoints read from an MCP server's discovery document let unauthenticated callers make the proxy send requests to internal hosts."
---

# GHSA-p8hg-wgxh-3m7x: OAuth endpoints taken from an MCP server's discovery document let unauthenticated callers send proxy requests to internal hosts

## What happened
When connecting to MCP servers using OAuth, LiteLLM used the authorization and token endpoints the server advertised in its metadata without validating them, and an unauthenticated route could drive this, turning the proxy into an SSRF relay.

## Relevance to nauth
nauth is the authorization server, not an OAuth client of MCP servers, and never fetches metadata from clients. Not applicable today; relevant if nauth ever supports CIMD client_id URLs.

## References
- https://github.com/BerriAI/litellm/security/advisories/GHSA-p8hg-wgxh-3m7x
