---
id: GHSA-4fc4-wcmh-4g86
project: MCP Inspector
category: mcp-gateway
published: 2026-10-21
severity: critical
cvss: 9.6
affected: "@modelcontextprotocol/inspector >= 0.13.0, <= 1.0.2; @modelcontextprotocol/inspector-client >= 0.13.0, <= 1.0.2"
fixed: "@modelcontextprotocol/inspector 1.0.3; @modelcontextprotocol/inspector-client 1.0.3"
class: OAuth callback abuse / RCE
relevance: low
summary: "A malicious OAuth callback could switch the Inspector from HTTP to stdio transport and run a local command."
---

# GHSA-4fc4-wcmh-4g86: Malicious MCP OAuth callback can switch transport to stdio and execute arbitrary local commands (RCE)

## What happened
The Inspector's OAuth callback page restored connection settings from parameters a malicious server could influence, including the transport and command, so completing an OAuth flow could launch an arbitrary local process.

## Relevance to nauth
Client/developer-tool issue; nauth is the server side. Lesson for nauth's own callbacks (src/gateway/login.rs): restore only server-side state keyed by the sealed state cookie, never configuration from callback parameters.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-4fc4-wcmh-4g86
