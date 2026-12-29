---
id: GHSA-5j8j-256g-vvp5
project: mcp-atlassian (remote MCP server)
category: mcp-gateway
published: 2026-08-19
severity: critical
cvss: 10
affected: "<= 0.23.0"
fixed: "0.23.1"
class: auth bypass
relevance: high
summary: "Under --transport sse the user token middleware never matched SSE paths, so anyone could run tools as the operator."
---

# GHSA-5j8j-256g-vvp5: Unauthenticated tool execution as operator via `--transport sse` (UserTokenMiddleware never matches SSE paths)

## What happened
The middleware only learned the streamable HTTP path; on the SSE transport the path was never set, so the middleware skipped every request and tools ran with the operator's configured credentials.

## Relevance to nauth
Transport-specific auth gaps are a recurring MCP bug. nauth authenticates at the proxy level before looking at the transport, so SSE, streamable HTTP and WebSocket share one code path. Keep integration tests covering each transport (the tests use a Python child fixture).

## References
- https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-5j8j-256g-vvp5
