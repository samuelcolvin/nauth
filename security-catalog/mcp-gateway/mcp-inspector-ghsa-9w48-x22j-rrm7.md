---
id: GHSA-9w48-x22j-rrm7
project: MCP Inspector
category: mcp-gateway
published: 2026-11-12
severity: medium
cvss: 6.5
affected: ">= 2.0.0, <= 2.14.0"
fixed: "2.15.0"
class: denial of service (unbounded SSE buffering)
relevance: medium
summary: "A malicious MCP server could crash the Inspector proxy by keeping a POST SSE response open and unbounded."
---

# GHSA-9w48-x22j-rrm7: A malicious MCP server can crash the Inspector proxy and all its sessions via an unbounded POST SSE response

## What happened
The proxy buffered the whole event-stream response to a POST while waiting for the final reply, so a server that withheld the reply and kept streaming exhausted memory and killed every session.

## Relevance to nauth
nauth streams SSE responses without buffering (src/gateway/proxy.rs). Check no path buffers an upstream body (error handling, compression, logging) and that idle and total timeouts are sensible for long-lived streams.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-9w48-x22j-rrm7
