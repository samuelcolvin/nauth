---
id: GHSA-gghq-332h-wjmj
project: MCP Registry
category: mcp-oauth-jwt
published: 2026-11-27
severity: low
cvss: unknown
affected: github.com/modelcontextprotocol/registry >= 0.0.1, < 1.8.21
fixed: github.com/modelcontextprotocol/registry 1.8.21
class: resource exhaustion / DoS
relevance: medium
summary: "Oversized published records inflate catalog listing responses"
---

# GHSA-gghq-332h-wjmj: Oversized published records inflate catalog listing responses

## What happened
The MCP Registry advisory "Oversized published records inflate catalog listing responses" was published on 2026-11-27. In affected versions of MCP Registry, a publisher could submit a server record with large nested fields. The public catalog included the full record in listing responses, increasing the data clients had to receive and process. The reporter confirmed the effect on a local instance. Production-wide availability impact has not been established. The hosted registry reduces repeated work through caching, prepared listing responses and negotiated gzip compression. Severity is Low. Upgrade the registry server to v1.8.21 or later. Affected: github.com/modelcontextprotocol/registry >= 0.0.1, < 1.8.21. Fixed: github.com/modelcontextprotocol/registry 1.8.21.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Check that every buffering route has a body limit and that rate limits (src/oauth.rs register/token) cover unauthenticated work.

## References
- https://github.com/advisories/GHSA-gghq-332h-wjmj
- https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-gghq-332h-wjmj
