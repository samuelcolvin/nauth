---
id: GHSA-2fw8-7jmw-r937
project: MCP Inspector
category: mcp-oauth-jwt
published: 2026-11-04
severity: medium
cvss: 6.5
affected: "@modelcontextprotocol/inspector >= 2.0.0, <= 2.13.0; @modelcontextprotocol/inspector <= 1.0.3"
fixed: "@modelcontextprotocol/inspector 2.14.0; @modelcontextprotocol/inspector 1.0.4"
class: resource exhaustion / DoS
relevance: medium
summary: "MCP Inspector can stall on a malicious tool output schema regex."
---

# GHSA-2fw8-7jmw-r937: MCP Inspector can stall on a malicious tool output schema regex.

## What happened
The MCP Inspector advisory "MCP Inspector can stall on a malicious tool output schema regex." was published on 2026-11-04. After a user calls a tool on a malicious MCP server, the server can return a result that triggers catastrophic backtracking in its advertised outputSchema.pattern. Inspector validates that result synchronously on the UI path, so the app can become unresponsive. Inspector treats a remote server’s outputSchema as trusted validator input. After a tool call it runs the server’s schema (including any pattern) against the server’s structuredContent on the main thread with no complexity limit or timeout. Affected: @modelcontextprotocol/inspector >= 2.0.0, <= 2.13.0; @modelcontextprotocol/inspector <= 1.0.3. Fixed: @modelcontextprotocol/inspector 2.14.0; @modelcontextprotocol/inspector 1.0.4.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Every buffering route has a 64 KiB body limit (`endpoints::BODY_LIMIT`); nauth has no rate limits, so unauthenticated work is bounded only by `limits.concurrency`, `limits.registered_clients` and whatever is in front of it.

## References
- https://github.com/advisories/GHSA-2fw8-7jmw-r937
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-2fw8-7jmw-r937
