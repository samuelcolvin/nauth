---
id: GHSA-77rc-j3p4-jpf5
project: MCP Inspector
category: mcp-oauth-jwt
published: 2026-12-11
severity: medium
cvss: 4.3
affected: "@modelcontextprotocol/inspector >= 2.0.0, <= 2.18.0"
fixed: "@modelcontextprotocol/inspector 2.19.0"
class: resource exhaustion / DoS
relevance: medium
summary: "Web client: an XML resource from a malicious MCP server makes formatXml build output quadratic in its size, exhausting the tab's memory"
---

# GHSA-77rc-j3p4-jpf5: Web client: an XML resource from a malicious MCP server makes formatXml build output quadratic in its size, exhausting the tab's memory

## What happened
The MCP Inspector advisory "Web client: an XML resource from a malicious MCP server makes formatXml build output quadratic in its size, exhausting the tab's memory" was published on 2026-12-11. Nothing was tested in a browser or against a running Inspector. The growth below comes from running the web client's own formatXml function, copied unchanged from tag 2.18.0 (and 2.0.0), under Node on my own machine; the path from a server response to that function was read in the code, not exercised. Affected: @modelcontextprotocol/inspector >= 2.0.0, <= 2.18.0. Fixed: @modelcontextprotocol/inspector 2.19.0.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Every buffering route has a 64 KiB body limit (`endpoints::BODY_LIMIT`); nauth has no rate limits, so unauthenticated work is bounded only by `limits.concurrency`, `limits.registered_clients` and whatever is in front of it.

## References
- https://github.com/advisories/GHSA-77rc-j3p4-jpf5
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-77rc-j3p4-jpf5
