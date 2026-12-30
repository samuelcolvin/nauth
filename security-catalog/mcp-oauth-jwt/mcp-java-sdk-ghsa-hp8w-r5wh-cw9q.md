---
id: GHSA-hp8w-r5wh-cw9q
project: MCP Java SDK
category: mcp-oauth-jwt
published: 2026-10-20
severity: high
cvss: 7.1
affected: io.modelcontextprotocol.sdk:mcp-core >= 0.11.0, 0 < 0.18.5; io.modelcontextprotocol.sdk:mcp-core >= 1.0.0, < 1.1.5; io.modelcontextprotocol.sdk:mcp-core >= 2.0.0, < 2.1.0
fixed: io.modelcontextprotocol.sdk:mcp-core 0.18.5; io.modelcontextprotocol.sdk:mcp-core 1.1.5; io.modelcontextprotocol.sdk:mcp-core 2.1.0
class: DNS rebinding / Origin validation
relevance: medium
summary: "Default stateless Servlet transport accepts browser cross-origin tool calls"
---

# GHSA-hp8w-r5wh-cw9q: Default stateless Servlet transport accepts browser cross-origin tool calls

## What happened
The MCP Java SDK advisory "Default stateless Servlet transport accepts browser cross-origin tool calls" was published on 2026-10-20. In affected versions, the Stateless server transport in mcp-core (HttpServletStatelessServerTransport) parsed incoming JSON-RPC messages regardless of the request's Content-Type. A malicious web page could make a visitor's browser send a tools/call request with Content-Type: text/plain (e.g. using mode: "no-cors") to a reachable MCP server. Browsers send such requests cross-origin without a CORS preflight. The server executed the requested tool even though the page could not read the response. A server is only affected if all of the following apply: Affected: io.modelcontextprotocol.sdk:mcp-core >= 0.11.0, 0 < 0.18.5; io.modelcontextprotocol.sdk:mcp-core >= 1.0.0, < 1.1.5; io.modelcontextprotocol.sdk:mcp-core >= 2.0.0, < 2.1.0. Fixed: io.modelcontextprotocol.sdk:mcp-core 0.18.5; io.modelcontextprotocol.sdk:mcp-core 1.1.5; io.modelcontextprotocol.sdk:mcp-core 2.1.0.

## Relevance to nauth
nauth is a public reverse proxy, not a localhost server, but it routes on the requested authority (src/server.rs requested_host) and guards cookie-authenticated POSTs with src/gateway/login.rs same_origin (Sec-Fetch-Site, else Origin). Check that every state-changing endpoint (consent decide, logout, admin) goes through same_origin and that an unknown Host is refused rather than served.

## References
- https://github.com/advisories/GHSA-hp8w-r5wh-cw9q
- https://github.com/modelcontextprotocol/java-sdk/security/advisories/GHSA-hp8w-r5wh-cw9q
