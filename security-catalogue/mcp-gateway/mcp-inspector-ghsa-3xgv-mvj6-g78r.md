---
id: GHSA-3xgv-mvj6-g78r
project: MCP Inspector
category: mcp-gateway
published: 2026-11-18
severity: medium
cvss: 6.5
affected: "@modelcontextprotocol/inspector >= 2.7.0, <= 2.15.0; @modelcontextprotocol/inspector <= 1.0.5; @modelcontextprotocol/inspector-server <= 1.0.5"
fixed: "@modelcontextprotocol/inspector 2.16.0; @modelcontextprotocol/inspector 1.0.6; @modelcontextprotocol/inspector-server 1.0.6"
class: denial of service (unbounded SSE buffering)
relevance: medium
summary: "The legacy SSE GET stream was also buffered without a cap, bypassing the GHSA-9w48 fix."
---

# GHSA-3xgv-mvj6-g78r: A malicious MCP server can crash the Inspector backend via an unbounded long-lived (GET event-stream) read, bypassing the GHSA-9w48 cap

## What happened
For servers on the legacy SSE transport, the backend buffered the server-to-client stream with no size limit, so a malicious server could grow memory until the process died.

## Relevance to nauth
Same check as GHSA-9w48-x22j-rrm7: nauth must pass streams through without accumulating them.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-3xgv-mvj6-g78r
