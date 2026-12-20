---
id: GHSA-gv3m-3mvj-w6f2
project: IBM ContextForge MCP Gateway
category: mcp-oauth-jwt
published: 2026-08-25
severity: critical
cvss: 9.1
affected: mcp-contextforge-gateway < v1.0.7
fixed: mcp-contextforge-gateway v1.0.7
class: SSRF
relevance: low
summary: "Server-Side Request Forgery (SSRF) in url_to_markdown_server via Unvalidated URL Fetching"
---

# GHSA-gv3m-3mvj-w6f2: Server-Side Request Forgery (SSRF) in url_to_markdown_server via Unvalidated URL Fetching

## What happened
The IBM ContextForge MCP Gateway advisory "Server-Side Request Forgery (SSRF) in url_to_markdown_server via Unvalidated URL Fetching" was published on 2026-08-25. The url_to_markdown_server module, a production MCP server distributed as part of IBM/mcp-context-forge, contains a critical Server-Side Request Forgery (SSRF) vulnerability. The fetch_url_content() method in UrlToMarkdownConverter directly fetches attacker-controlled URLs via httpx without any SSRF protections. Affected: mcp-contextforge-gateway < v1.0.7. Fixed: mcp-contextforge-gateway v1.0.7.

## Relevance to nauth
nauth only fetches configured URLs (provider token, keys and API URLs from config, plus the configured upstream) and never a URL taken from a client, so request_uri, client metadata documents or JWKS-by-URL do not exist here. Keep it that way if client ID metadata document support is added.

## References
- https://github.com/advisories/GHSA-gv3m-3mvj-w6f2
- https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-gv3m-3mvj-w6f2
