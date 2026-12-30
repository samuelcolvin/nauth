---
id: GHSA-55mv-72ff-88r2
project: FastMCP
category: mcp-gateway
published: 2026-12-15
severity: high
cvss: 7.5
affected: "< 1.19.0"
fixed: "1.19.0"
class: command injection via OAuth authorization URL
relevance: low
summary: "fastmcp-ts opened the server-supplied authorization URL with cmd /c start on Windows, allowing command injection."
---

# GHSA-55mv-72ff-88r2: fastmcp-ts: Windows command injection in openBrowser() via unescaped OAuth authorization URL

## What happened
The TypeScript OAuth client launched the browser through cmd.exe with a URL taken from metadata the MCP server controls; cmd metacharacters in the URL ran commands on the user's machine. This is the same class as CVE-2025-6514 in mcp-remote.

## Relevance to nauth
Client-side issue. nauth's authorization_endpoint is a fixed URL under the site origin (src/gateway/oauth.rs), so it cannot be used to attack clients this way.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-55mv-72ff-88r2
