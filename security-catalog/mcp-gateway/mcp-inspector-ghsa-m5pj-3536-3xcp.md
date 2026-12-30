---
id: GHSA-m5pj-3536-3xcp
project: MCP Inspector
category: mcp-gateway
published: 2026-10-21
severity: medium
cvss: unknown
affected: "@modelcontextprotocol/inspector >= 2.0.0, <= 2.11.0; @modelcontextprotocol/inspector >= 0.21.2, <= 1.0.2; @modelcontextprotocol/inspector-server >= 0.21.2, <= 1.0.2"
fixed: "@modelcontextprotocol/inspector 2.12.0; @modelcontextprotocol/inspector 1.0.3; @modelcontextprotocol/inspector-server 1.0.3"
class: denial of service (unbounded body)
relevance: low
summary: "The /api/fetch proxy read upstream responses with no size cap."
---

# GHSA-m5pj-3536-3xcp: MCP Inspector v2.7.0 — /api/fetch proxy has no size cap on the proxied response body (memory-exhaustion DoS)

## What happened
The fetch proxy awaited the whole upstream response as text and re-serialized it, so a large response exhausted memory.

## Relevance to nauth
Check the reads of Google JWKS and token responses in src/gateway/login.rs are size-limited.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-m5pj-3536-3xcp
