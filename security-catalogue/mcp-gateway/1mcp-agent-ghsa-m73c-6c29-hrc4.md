---
id: GHSA-m73c-6c29-hrc4
project: 1MCP agent
category: mcp-gateway
published: 2026-11-18
severity: medium
cvss: 6.8
affected: ">= 0.31.0-beta1, <= 0.32.0-beta1"
fixed: "0.32.0"
class: cross-origin request
relevance: low
summary: "Cross-origin web pages could call the local REST tool-invocation API when authentication was off."
---

# GHSA-m73c-6c29-hrc4: Cross-origin requests could reach the local REST tool-invocation API

## What happened
The REST API accepted cross-origin requests, so a visited page could invoke tools when 1MCP ran without authentication.

## Relevance to nauth
Not applicable to nauth.

## References
- https://github.com/1mcp-app/agent/security/advisories/GHSA-m73c-6c29-hrc4
