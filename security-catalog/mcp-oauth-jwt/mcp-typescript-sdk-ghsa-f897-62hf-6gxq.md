---
id: GHSA-f897-62hf-6gxq
project: MCP TypeScript SDK
category: mcp-oauth-jwt
published: 2026-10-27
severity: high
cvss: 7.5
affected: "@modelcontextprotocol/sdk >= 1.10.0, < 1.30.1; @modelcontextprotocol/server >= 2.0.0, < 2.1.0; @modelcontextprotocol/node >= 2.0.0, < 2.1.0; @modelcontextprotocol/hono >= 2.0.0, < 2.0.1"
fixed: "@modelcontextprotocol/sdk 1.30.1; @modelcontextprotocol/server 2.1.0; @modelcontextprotocol/node 2.1.0; @modelcontextprotocol/hono 2.0.1"
class: resource exhaustion / DoS
relevance: medium
summary: "MCP TypeScript SDK: HTTP server transports and handlers did not limit request body size or JSON-RPC batch length"
---

# GHSA-f897-62hf-6gxq: MCP TypeScript SDK: HTTP server transports and handlers did not limit request body size or JSON-RPC batch length

## What happened
The MCP TypeScript SDK advisory "MCP TypeScript SDK: HTTP server transports and handlers did not limit request body size or JSON-RPC batch length" was published on 2026-10-27. In affected versions, MCP servers reachable over HTTP put no limit on the size of a POST body or on the number of messages in a JSON-RPC batch. Large requests could exhaust the server's memory, and one long batch could block it from serving anyone else. No credentials were needed, unless your application authenticates requests before they reach the SDK. Yes, if clients you do not fully trust can reach your server over Streamable HTTP. A body parser such as express.json() does not protect you, because it does not limit batch length. Affected: @modelcontextprotocol/sdk >= 1.10.0, < 1.30.1; @modelcontextprotocol/server >= 2.0.0, < 2.1.0; @modelcontextprotocol/node >= 2.0.0, < 2.1.0; @modelcontextprotocol/hono >= 2.0.0, < 2.0.1. Fixed: @modelcontextprotocol/sdk 1.30.1; @modelcontextprotocol/server 2.1.0; @modelcontextprotocol/node 2.1.0; @modelcontextprotocol/hono 2.0.1.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Every buffering route has a 64 KiB body limit (`endpoints::BODY_LIMIT`); nauth has no rate limits, so unauthenticated work is bounded only by `limits.concurrency`, `limits.registered_clients` and whatever is in front of it.

## References
- https://github.com/advisories/GHSA-f897-62hf-6gxq
- https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-f897-62hf-6gxq
- https://github.com/modelcontextprotocol/typescript-sdk/pull/2698
- https://github.com/modelcontextprotocol/typescript-sdk/pull/2717
- https://github.com/modelcontextprotocol/typescript-sdk/commit/7b781ed4e25355a25d15974f3c76de81299694ed
- https://github.com/modelcontextprotocol/typescript-sdk/commit/a9f6eb709b85459d01e8f2a9e881fef2621756c1
- https://github.com/modelcontextprotocol/typescript-sdk/releases/tag/1.30.1
- https://github.com/modelcontextprotocol/typescript-sdk/releases/tag/@modelcontextprotocol/hono@2.0.1
