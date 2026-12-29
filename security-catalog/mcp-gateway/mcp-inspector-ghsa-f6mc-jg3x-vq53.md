---
id: GHSA-f6mc-jg3x-vq53
project: MCP Inspector
category: mcp-gateway
published: 2026-10-21
severity: medium
cvss: unknown
affected: "@modelcontextprotocol/inspector >= 1.0.0, <= 1.0.2; @modelcontextprotocol/inspector-server >= 1.0.0, <= 1.0.2"
fixed: "@modelcontextprotocol/inspector 1.0.3; @modelcontextprotocol/inspector-server 1.0.3"
class: credential leak via redirect
relevance: low
summary: "The /fetch proxy forwarded Authorization and Cookie headers across cross-origin redirects."
---

# GHSA-f6mc-jg3x-vq53: /fetch proxy leaks Authorization/Cookie headers across cross-origin redirects (regression from the SSRF hardening in v1.0.0)

## What happened
After SSRF hardening, the Inspector's fetch proxy followed redirects while keeping caller headers, so a redirect to another host received the user's Authorization and cookies.

## Relevance to nauth
nauth's outbound client disables redirects (src/tls.rs). For proxied responses, nauth passes the upstream's 3xx to the client rather than following it, which is correct.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-f6mc-jg3x-vq53
