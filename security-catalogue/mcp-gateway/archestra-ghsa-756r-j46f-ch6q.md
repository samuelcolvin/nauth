---
id: GHSA-756r-j46f-ch6q
project: Archestra
category: mcp-gateway
published: 2026-10-15
severity: medium
cvss: 5.4
affected: ">= platform-v1.0.48, < platform-v1.3.74"
fixed: platform-v1.3.74
class: policy bypass
relevance: low
summary: "Direct MCP tool calls from internal chat skipped block_always and sensitive-context policies."
---

# GHSA-756r-j46f-ch6q: Internal chat runs direct MCP tool calls without the block_always / sensitive-context tool-call policies (only require_approval is enforced on that path)

## What happened
Only the require_approval policy was enforced on the internal chat path for direct tool calls, so tools that should be blocked always could still run.

## Relevance to nauth
nauth enforces no tool policies. Not applicable.

## References
- https://github.com/archestra-ai/archestra/security/advisories/GHSA-756r-j46f-ch6q
