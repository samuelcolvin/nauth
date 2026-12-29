---
id: GHSA-fvg8-f358-w2c8
project: MCP Inspector
category: mcp-gateway
published: 2026-11-12
severity: low
cvss: 3.1
affected: "@modelcontextprotocol/inspector >= 2.0.0, <= 2.14.0; @modelcontextprotocol/inspector <= 1.0.4; @modelcontextprotocol/inspector-server <= 1.0.4"
fixed: "@modelcontextprotocol/inspector 2.15.0; @modelcontextprotocol/inspector 1.0.5; @modelcontextprotocol/inspector-server 1.0.5"
class: SSRF
relevance: low
summary: "Gaps in fetchGuard.ts allowed server-side request forgery."
---

# GHSA-fvg8-f358-w2c8: [fetchGuard.ts] CWE-918: Server-Side Request Forgery (SSRF)

## What happened
An Anthropic bug bounty report found the Inspector's outbound fetch guard could be bypassed to reach destinations it meant to block.

## Relevance to nauth
Not applicable to nauth.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-fvg8-f358-w2c8
