---
id: GHSA-rh5v-38gg-q3jj
project: mcp-atlassian (remote MCP server)
category: mcp-gateway
published: 2026-11-08
severity: high
cvss: 7.2
affected: "< 0.24.1"
fixed: "0.24.1"
class: SSRF / auth gate bypass
relevance: medium
summary: "X-Atlassian-*-Url headers allowed unauthenticated SSRF and bypassed the authentication gate in multi-user HTTP mode."
---

# GHSA-rh5v-38gg-q3jj: Unauthenticated SSRF and authentication-gate bypass via X-Atlassian-{Jira,Confluence}-Url request headers in multi-user HTTP transport

## What happened
In the documented remote deployment, a client could send headers naming the Jira or Confluence base URL, which both redirected server requests to arbitrary hosts and changed how the auth gate classified the request.

## Relevance to nauth
Header-driven routing combined with auth is the risk. nauth overwrites X-Forwarded-Host and never routes on request headers. No action needed.

## References
- https://github.com/sooperset/mcp-atlassian/security/advisories/GHSA-rh5v-38gg-q3jj
