---
id: GHSA-f4rf-6ghj-mhr6
project: MCP PHP SDK
category: mcp-oauth-jwt
published: 2026-11-10
severity: low
cvss: 3.7
affected: mcp/sdk >= 0.8.0, <= 0.8.1
fixed: mcp/sdk 0.9.0
class: resource exhaustion / DoS
relevance: medium
summary: "OAuth middleware endpoints bypass request body limits and allow unauthenticated memory exhaustion"
---

# GHSA-f4rf-6ghj-mhr6: OAuth middleware endpoints bypass request body limits and allow unauthenticated memory exhaustion

## What happened
The MCP PHP SDK advisory "OAuth middleware endpoints bypass request body limits and allow unauthenticated memory exhaustion" was published on 2026-11-10. StreamableHttpTransport documents and enforces a default 4 MiB upper bound for POST request bodies. However, middleware runs before the transport request handler, and the public OAuth /token and /register middleware endpoints consume their request bodies directly without any size limit. An unauthenticated remote client can therefore send a body larger than the configured maxBodyBytes value to either endpoint. Affected: mcp/sdk >= 0.8.0, <= 0.8.1. Fixed: mcp/sdk 0.9.0.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Check that every buffering route has a body limit and that rate limits (src/oauth.rs register/token) cover unauthenticated work.

## References
- https://github.com/advisories/GHSA-f4rf-6ghj-mhr6
- https://github.com/modelcontextprotocol/php-sdk/security/advisories/GHSA-f4rf-6ghj-mhr6
