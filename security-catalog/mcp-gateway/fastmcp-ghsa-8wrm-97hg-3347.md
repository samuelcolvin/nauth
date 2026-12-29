---
id: GHSA-8wrm-97hg-3347
project: FastMCP
category: mcp-gateway
published: 2026-12-12
severity: high
cvss: unknown
affected: fastmcp >= 4.0.0, < 4.2.9; fastmcp-slim >= 4.0.0, < 4.2.9; fastmcp >= 3.4.3, < 3.4.14; fastmcp-slim >= 3.4.3, < 3.4.14
fixed: fastmcp 4.2.9; fastmcp-slim 4.2.9; fastmcp 3.4.14; fastmcp-slim 3.4.14
class: DNS rebinding
relevance: low
summary: "Servers started with run() on loopback accepted any Host and Origin."
---

# GHSA-8wrm-97hg-3347: Servers started with run() on a loopback address accepted any Host and Origin (DNS rebinding)

## What happened
FastMCP's own Host and Origin check was off by default and it disabled the MCP SDK's DNS rebinding check, so a loopback server could be driven from a malicious web page via DNS rebinding.

## Relevance to nauth
nauth checks Host against site.host on every request (src/server.rs). The loopback JWKS exception is GET-only and public data. No action needed.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-8wrm-97hg-3347
