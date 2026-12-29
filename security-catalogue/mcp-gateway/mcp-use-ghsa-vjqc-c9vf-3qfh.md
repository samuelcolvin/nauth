---
id: GHSA-vjqc-c9vf-3qfh
project: mcp-use
category: mcp-gateway
published: 2026-12-18
severity: high
cvss: unknown
affected: "@mcp-use/inspector < 20.5.0; @mcp-use/cli < 5.7.0"
fixed: "@mcp-use/inspector 20.5.0; @mcp-use/cli 5.7.0"
class: CORS misconfiguration / local SSRF
relevance: low
summary: "The mcp-use Inspector proxy accepted requests from any web origin, exposing the developer's loopback services."
---

# GHSA-vjqc-c9vf-3qfh: Inspector proxy accepts requests from any web origin, exposing the developer's loopback services

## What happened
The Inspector's MCP proxy, OAuth proxy and events routes answered any origin with permissive CORS, so a visited web page could use the proxy to reach loopback services.

## Relevance to nauth
Check nauth's CORS: OAuth metadata may be readable cross-origin, but no credentialed or state-changing route should allow other origins.

## References
- https://github.com/mcp-use/mcp-use/security/advisories/GHSA-vjqc-c9vf-3qfh
