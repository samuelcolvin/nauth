---
id: GHSA-2hm9-qff2-hrpj
project: MCP Java SDK
category: mcp-oauth-jwt
published: 2026-10-20
severity: high
cvss: unknown
affected: io.modelcontextprotocol.sdk:mcp-core >= 0.11.0, 0 < 0.18.5; io.modelcontextprotocol.sdk:mcp-core >= 1.0.0, < 1.1.5; io.modelcontextprotocol.sdk:mcp-core >= 2.0.0, < 2.1.0
fixed: io.modelcontextprotocol.sdk:mcp-core 0.18.5; io.modelcontextprotocol.sdk:mcp-core 1.1.5; io.modelcontextprotocol.sdk:mcp-core 2.1.0
class: resource exhaustion / DoS
relevance: medium
summary: "Unbounded session retention in the Streamable HTTP transport allows an initialize flood DoS"
---

# GHSA-2hm9-qff2-hrpj: Unbounded session retention in the Streamable HTTP transport allows an initialize flood DoS

## What happened
The MCP Java SDK advisory "Unbounded session retention in the Streamable HTTP transport allows an initialize flood DoS" was published on 2026-10-20. In affected versions, the Streamable HTTP server transport in mcp-core (HttpServletStreamableServerTransportProvider) created a new session for every initialize request and kept it until the client sent an explicit DELETE. It had no idle timeout and no background eviction. An attacker could send initialize requests in a loop without ever deleting the sessions, and the server's memory use would grow until the process ran out of heap. Affected: io.modelcontextprotocol.sdk:mcp-core >= 0.11.0, 0 < 0.18.5; io.modelcontextprotocol.sdk:mcp-core >= 1.0.0, < 1.1.5; io.modelcontextprotocol.sdk:mcp-core >= 2.0.0, < 2.1.0. Fixed: io.modelcontextprotocol.sdk:mcp-core 0.18.5; io.modelcontextprotocol.sdk:mcp-core 1.1.5; io.modelcontextprotocol.sdk:mcp-core 2.1.0.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Check that every buffering route has a body limit and that rate limits (src/oauth.rs register/token) cover unauthenticated work.

## References
- https://github.com/advisories/GHSA-2hm9-qff2-hrpj
- https://github.com/modelcontextprotocol/java-sdk/security/advisories/GHSA-2hm9-qff2-hrpj
