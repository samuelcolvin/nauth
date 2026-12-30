---
id: GHSA-q978-78c7-phqw
project: MCP Inspector
category: mcp-gateway
published: 2026-10-21
severity: high
cvss: 8.8
affected: ">= 2.0.0, <= 2.11.0"
fixed: "2.12.0"
class: command injection via OAuth authorization URL
relevance: low
summary: "A remote MCP server could run code on Windows and WSL through the OAuth authorization URL it advertised."
---

# GHSA-q978-78c7-phqw: A remote MCP server can execute arbitrary code on the user's machine through the OAuth authorization URL (PowerShell subexpression injection on Windows and WSL)

## What happened
When a server answered 401 and named an authorization endpoint, the Inspector passed that string to PowerShell to open a browser, and PowerShell subexpressions in it executed. This repeats the mcp-remote CVE-2025-6514 pattern.

## Relevance to nauth
Client/developer-tool issue; nauth is the server side. nauth advertises only fixed endpoints under its own origin (authorization_server_metadata in src/gateway/oauth.rs), so it cannot be the vector.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-q978-78c7-phqw
