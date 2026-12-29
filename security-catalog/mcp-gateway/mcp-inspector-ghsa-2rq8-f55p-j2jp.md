---
id: GHSA-2rq8-f55p-j2jp
project: MCP Inspector
category: mcp-gateway
published: 2026-10-21
severity: medium
cvss: 5.3
affected: "@modelcontextprotocol/inspector >= 0.14.1, <= 1.0.2; @modelcontextprotocol/inspector-client >= 0.14.1, <= 1.0.2"
fixed: "@modelcontextprotocol/inspector 1.0.3; @modelcontextprotocol/inspector-client 1.0.3"
class: token leak via query-controlled endpoint
relevance: low
summary: "The proxy address could be set from URL query parameters, so the session token was sent to an attacker's origin."
---

# GHSA-2rq8-f55p-j2jp: MCP Inspector leaks proxy session token to query-controlled proxy origin

## What happened
MCP_PROXY_FULL_ADDRESS could come from the page URL, and on load the client sent its proxy session token to that address, letting a crafted link capture it.

## Relevance to nauth
Client/developer-tool issue; nauth is the server side. nauth never sends credentials to a URL taken from a request.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-2rq8-f55p-j2jp
