---
id: GHSA-8qgq-27v6-55w3
project: MCP Inspector
category: mcp-gateway
published: 2026-10-21
severity: low
cvss: unknown
affected: "@modelcontextprotocol/inspector >= 0.14.2, <= 1.0.2; @modelcontextprotocol/inspector-server >= 0.14.2, <= 1.0.2"
fixed: "@modelcontextprotocol/inspector 1.0.3; @modelcontextprotocol/inspector-server 1.0.3"
class: credentials in logs
relevance: low
summary: "The Inspector proxy logged SSE authentication and custom headers verbatim."
---

# GHSA-8qgq-27v6-55w3: SSE auth/custom headers are logged verbatim by the Inspector proxy

## What happened
Headers forwarded to upstream SSE servers, including Authorization, were written to logs.

## Relevance to nauth
Check nauth's logs and spans never include Authorization or cookies (src/telemetry.rs).

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-8qgq-27v6-55w3
