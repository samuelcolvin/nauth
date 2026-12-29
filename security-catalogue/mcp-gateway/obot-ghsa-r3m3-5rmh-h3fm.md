---
id: GHSA-r3m3-5rmh-h3fm
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-10-31
severity: medium
cvss: 4.1
affected: ">= v0.14.0, <= v0.26.3"
fixed: v0.27.0
class: SSRF guard bypass
relevance: low
summary: "Obot's block on loopback, private and link-local destinations could be bypassed three ways."
---

# GHSA-r3m3-5rmh-h3fm: SSRF protection bypasses

## What happened
The outbound request protection for remote MCP server URLs and other user-supplied URLs had gaps that let a user reach internal addresses anyway.

## Relevance to nauth
nauth makes no requests to user-supplied URLs. Not applicable.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-r3m3-5rmh-h3fm
