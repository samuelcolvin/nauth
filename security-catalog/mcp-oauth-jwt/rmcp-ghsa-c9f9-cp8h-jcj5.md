---
id: GHSA-c9f9-cp8h-jcj5
project: rmcp (MCP Rust SDK)
category: mcp-oauth-jwt
published: 2026-11-05
severity: medium
cvss: 6.5
affected: rmcp >= 0.2.0, < 3.9.0
fixed: rmcp 3.9.0
class: resource exhaustion / DoS
relevance: medium
summary: "Unbounded response-body buffering in rmcp Streamable HTTP clients allows memory exhaustion"
---

# GHSA-c9f9-cp8h-jcj5: Unbounded response-body buffering in rmcp Streamable HTTP clients allows memory exhaustion

## What happened
The rmcp (MCP Rust SDK) advisory "Unbounded response-body buffering in rmcp Streamable HTTP clients allows memory exhaustion" was published on 2026-11-05. The built-in Streamable HTTP clients in rmcp read non-streaming HTTP response bodies into memory with no size limit. A malicious or compromised MCP server can make a client buffer an arbitrarily large body and exhaust its memory (CWE-400, CWE-770). Both built-in StreamableHttpClient implementations are affected: Affected: rmcp >= 0.2.0, < 3.9.0. Fixed: rmcp 3.9.0.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Every buffering route has a 64 KiB body limit (`endpoints::BODY_LIMIT`); nauth has no rate limits, so unauthenticated work is bounded only by `limits.concurrency`, `limits.registered_clients` and whatever is in front of it.

## References
- https://github.com/advisories/GHSA-c9f9-cp8h-jcj5
- https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-c9f9-cp8h-jcj5
