---
id: GHSA-578v-pgw5-36gv
project: IBM ContextForge MCP Gateway
category: mcp-oauth-jwt
published: 2026-08-25
severity: high
cvss: 8.6
affected: IBM/mcp-context-forge v1.0.5
fixed: IBM/mcp-context-forge >=v1.0.7
class: SSRF
relevance: low
summary: "Server-Side Request Forgery (SSRF) in mcp-rss-search via Unvalidated URL Fetching"
---

# GHSA-578v-pgw5-36gv: Server-Side Request Forgery (SSRF) in mcp-rss-search via Unvalidated URL Fetching

## What happened
The IBM ContextForge MCP Gateway advisory "Server-Side Request Forgery (SSRF) in mcp-rss-search via Unvalidated URL Fetching" was published on 2026-08-25. The mcp-rss-search module, an MCP server distributed as part of IBM/mcp-context-forge, contains a Server-Side Request Forgery (SSRF) vulnerability. The fetch_feed() method in RSSParser directly fetches attacker-controlled URLs via httpx without any SSRF protections — no private IP blocking, no DNS rebinding mitigation, no URL allowlisting, and no IP address validation. Affected: IBM/mcp-context-forge v1.0.5. Fixed: IBM/mcp-context-forge >=v1.0.7.

## Relevance to nauth
nauth only fetches configured URLs (provider token, keys and API URLs from config, plus the configured upstream) and never a URL taken from a client, so request_uri, client metadata documents or JWKS-by-URL do not exist here. Keep it that way if client ID metadata document support is added.

## References
- https://github.com/advisories/GHSA-578v-pgw5-36gv
- https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-578v-pgw5-36gv
