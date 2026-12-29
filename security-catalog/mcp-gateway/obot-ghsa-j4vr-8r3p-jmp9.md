---
id: GHSA-j4vr-8r3p-jmp9
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-12-09
severity: high
cvss: 8.1
affected: ">= 0.26.0, <= 0.28.2"
fixed: "0.29.0"
class: authorization bypass via alternate path
relevance: low
summary: "Users could call vMCP tools an administrator had not granted by sending requests through an extra path on the connection URL."
---

# GHSA-j4vr-8r3p-jmp9: Users could call vMCP tools that an administrator had not granted them

## What happened
Per-user tool restrictions on a shared virtual MCP server were enforced only on the canonical connection path; an extra path suffix reached the same backend without the filter.

## Relevance to nauth
nauth has no per-tool restrictions. The general lesson: path-based decisions must match exactly what the upstream routes (see src/path.rs).

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-j4vr-8r3p-jmp9
