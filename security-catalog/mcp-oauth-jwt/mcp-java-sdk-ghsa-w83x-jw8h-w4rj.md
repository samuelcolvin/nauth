---
id: GHSA-w83x-jw8h-w4rj
project: MCP Java SDK
category: mcp-oauth-jwt
published: 2026-10-20
severity: medium
cvss: 5.3
affected: io.modelcontextprotocol.sdk:mcp-core >= 0.11.0, 0 < 0.18.5; io.modelcontextprotocol.sdk:mcp-core >= 1.0.0, < 1.1.5; io.modelcontextprotocol.sdk:mcp-core >= 2.0.0, < 2.1.0
fixed: io.modelcontextprotocol.sdk:mcp-core 0.18.5; io.modelcontextprotocol.sdk:mcp-core 1.1.5; io.modelcontextprotocol.sdk:mcp-core 2.1.0
class: information disclosure / logging
relevance: medium
summary: "Server/client session dispatch returns raw handler exception messages (and the full cause chain) to the peer → information disclosure"
---

# GHSA-w83x-jw8h-w4rj: Server/client session dispatch returns raw handler exception messages (and the full cause chain) to the peer → information disclosure

## What happened
The MCP Java SDK advisory "Server/client session dispatch returns raw handler exception messages (and the full cause chain) to the peer → information disclosure" was published on 2026-10-20. When a request handler fails with an exception that is not an McpError, the MCP Java SDK converts it into a JSON-RPC INTERNAL_ERROR response whose data field contains the entire error stack. If your application runs an McpServer whose tool, resource, prompt or completion handlers can fail with exceptions other than McpError, any connected client can receive the full cause chain of those exceptions. This applies to the stdio, SSE and Streamable HTTP server transports. The stateless server transport is not affected. Affected: io.modelcontextprotocol.sdk:mcp-core >= 0.11.0, 0 < 0.18.5; io.modelcontextprotocol.sdk:mcp-core >= 1.0.0, < 1.1.5; io.modelcontextprotocol.sdk:mcp-core >= 2.0.0, < 2.1.0. Fixed: io.modelcontextprotocol.sdk:mcp-core 0.18.5; io.modelcontextprotocol.sdk:mcp-core 1.1.5; io.modelcontextprotocol.sdk:mcp-core 2.1.0.

## Relevance to nauth
Check that nauth never logs bearer tokens, the ?auth= query value, cookies or provider secrets. Request spans in src/server.rs record only the path, and tracing calls in src/gateway/oauth.rs log client IDs and user IDs, not secrets.

## References
- https://github.com/advisories/GHSA-w83x-jw8h-w4rj
- https://github.com/modelcontextprotocol/java-sdk/security/advisories/GHSA-w83x-jw8h-w4rj
