---
id: GHSA-5fxr-h2mc-549g
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-11
severity: medium
cvss: 5.9
affected: "<= 0.78.1"
fixed: "0.79.0"
class: OAuth mix-up
relevance: low
summary: "thv run discovered the authorization server from metadata the remote MCP server pointed to, letting it steal tokens for other services."
---

# GHSA-5fxr-h2mc-549g: OAuth mix-up in thv run: remote MCP server can steal tokens for other services

## What happened
As a client, ToolHive trusted the remote server's protected resource metadata to name the authorization server, so a malicious server could point at another service's AS and receive tokens or codes meant for it.

## Relevance to nauth
Client-side issue. nauth includes iss in authorization responses (src/gateway/oauth.rs adds iss to redirects), which helps clients defend against mix-up (RFC 9207).

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-5fxr-h2mc-549g
