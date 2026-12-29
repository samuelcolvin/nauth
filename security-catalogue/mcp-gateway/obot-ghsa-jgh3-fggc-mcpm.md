---
id: GHSA-jgh3-fggc-mcpm
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-06-22
severity: high
cvss: 7.6
affected: "<= v0.24.0"
fixed: v0.24.0
class: SSRF
relevance: low
summary: "Remote MCP server URLs supplied at registration were fetched server-side with no destination checks."
---

# GHSA-jgh3-fggc-mcpm: Server-Side Request Forgery via remote MCP server URL

## What happened
Users registering a remote MCP server could point it at loopback, link-local or private addresses, and Obot connected to them.

## Relevance to nauth
Not applicable to nauth.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-jgh3-fggc-mcpm
