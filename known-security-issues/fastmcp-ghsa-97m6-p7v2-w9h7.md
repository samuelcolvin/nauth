---
id: GHSA-97m6-p7v2-w9h7
project: FastMCP
category: mcp-gateway
published: 2026-12-12
severity: high
cvss: unknown
affected: fastmcp < 3.4.15; fastmcp-slim < 3.4.15; fastmcp >= 4.0.0a1, < 4.2.8; fastmcp-slim >= 4.0.0a1, < 4.2.8
fixed: fastmcp 3.4.15; fastmcp-slim 3.4.15; fastmcp 4.2.8; fastmcp-slim 4.2.8
class: token passthrough
relevance: high
summary: "Authenticated FastMCP proxies forwarded the client's bearer token to the backend server by default."
---

# GHSA-97m6-p7v2-w9h7: Authenticated proxies forwarded the client's bearer token to the backend server

## What happened
A FastMCP proxy that had already validated the incoming Authorization header still sent it on to its HTTP or SSE backend, which the MCP spec forbids. The backend, or anyone controlling it, received a token issued for the proxy and could replay it.

## Relevance to nauth
This is the token passthrough rule nauth implements: to_upstream in src/headers.rs removes Authorization and the auth query parameter and substitutes a short-lived signed JWT. Keep a test that Authorization never reaches the upstream, including on WebSocket upgrades and with duplicated or oddly cased headers.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-97m6-p7v2-w9h7
