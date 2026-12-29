---
id: GHSA-5q7x-232h-f834
project: MCP Java SDK
category: mcp-oauth-jwt
published: 2026-08-19
severity: medium
cvss: 6.5
affected: io.modelcontextprotocol.sdk:mcp-core >= 0.18.0, < 0.18.4; io.modelcontextprotocol.sdk:mcp-core >= 1.0.0, < 1.1.4; io.modelcontextprotocol.sdk:mcp-core 2.0.0
fixed: io.modelcontextprotocol.sdk:mcp-core 0.18.4; io.modelcontextprotocol.sdk:mcp-core 1.1.4; io.modelcontextprotocol.sdk:mcp-core 2.0.1
class: resource exhaustion / DoS
relevance: medium
summary: "Unbounded reads when parsing Server-Sent Events in HTTP client transports"
---

# GHSA-5q7x-232h-f834: Unbounded reads when parsing Server-Sent Events in HTTP client transports

## What happened
The MCP Java SDK advisory "Unbounded reads when parsing Server-Sent Events in HTTP client transports" was published on 2026-08-19. The MCP Java SDK's HTTP client transports (HttpClientStreamableHttpTransport and HttpClientSseClientTransport) both parse Server-Sent Events through a shared subscriber, ResponseSubscribers.SseLineSubscriber. It accumulates every data: line into an unbounded StringBuilder and only flushes/dispatches the event on a blank line. A malicious or compromised MCP HTTP server can send an endless stream of data: lines without ever emitting the blank-line SSE terminator, causing unbounded heap growth in the client process until OOM or severe GC pressure. Affected: io.modelcontextprotocol.sdk:mcp-core >= 0.18.0, < 0.18.4; io.modelcontextprotocol.sdk:mcp-core >= 1.0.0, < 1.1.4; io.modelcontextprotocol.sdk:mcp-core 2.0.0. Fixed: io.modelcontextprotocol.sdk:mcp-core 0.18.4; io.modelcontextprotocol.sdk:mcp-core 1.1.4; io.modelcontextprotocol.sdk:mcp-core 2.0.1.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Every buffering route has a 64 KiB body limit (`endpoints::BODY_LIMIT`); nauth has no rate limits, so unauthenticated work is bounded only by `limits.concurrency`, `limits.registered_clients` and whatever is in front of it.

## References
- https://github.com/advisories/GHSA-5q7x-232h-f834
- https://github.com/modelcontextprotocol/java-sdk/security/advisories/GHSA-5q7x-232h-f834
