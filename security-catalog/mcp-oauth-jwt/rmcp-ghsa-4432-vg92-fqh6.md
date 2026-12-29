---
id: GHSA-4432-vg92-fqh6
project: rmcp (MCP Rust SDK)
category: mcp-oauth-jwt
published: 2026-10-20
severity: high
cvss: 7.5
affected: rmcp >= 3.0.0, < 3.6.0
fixed: rmcp 3.6.0
class: resource exhaustion / DoS
relevance: medium
summary: "Unauthenticated unbounded tool_schemas cache growth in rmcp Streamable HTTP server transport leads to remote denial-of-service"
---

# GHSA-4432-vg92-fqh6: Unauthenticated unbounded tool_schemas cache growth in rmcp Streamable HTTP server transport leads to remote denial-of-service

## What happened
The rmcp (MCP Rust SDK) advisory "Unauthenticated unbounded tool_schemas cache growth in rmcp Streamable HTTP server transport leads to remote denial-of-service" was published on 2026-10-20. StreamableHttpService cached the result of ServerHandler::get_tool in a process-wide map keyed by the params.name of incoming tools/call requests. The map had no size limit and no eviction, and it cached unknown names too. A client that could reach the endpoint could send tools/call requests with distinct tool names, each up to the 4 MiB default body limit, and grow server memory until the process ran out of memory. Affected: rmcp >= 3.0.0, < 3.6.0. Fixed: rmcp 3.6.0.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Every buffering route has a 64 KiB body limit (`endpoints::BODY_LIMIT`); nauth has no rate limits, so unauthenticated work is bounded only by `limits.concurrency`, `limits.registered_clients` and whatever is in front of it.

## References
- https://github.com/advisories/GHSA-4432-vg92-fqh6
- https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-4432-vg92-fqh6
