---
id: GHSA-5572-x678-xmv8
project: MCP Inspector
category: mcp-gateway
published: 2026-11-12
severity: medium
cvss: 5
affected: ">= 2.10.0, <= 2.14.0"
fixed: "2.15.0"
class: authorization bypass
relevance: low
summary: "An authorization check in paths.ts could be bypassed."
---

# GHSA-5572-x678-xmv8: [paths.ts] CWE-863 Authorization Bypass

## What happened
An Anthropic bug bounty report found path handling in the Inspector let requests reach functionality the path check should have refused.

## Relevance to nauth
General lesson for nauth's path checks in src/path.rs: decide on the normalized path the router uses.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-5572-x678-xmv8
