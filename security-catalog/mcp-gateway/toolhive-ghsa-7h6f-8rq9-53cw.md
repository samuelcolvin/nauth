---
id: GHSA-7h6f-8rq9-53cw
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-10-22
severity: medium
cvss: 4.2
affected: ">= 0.41.0, < 0.56.0"
fixed: "0.56.0"
class: DNS rebinding check skipped
relevance: low
summary: "Requests using the 2026-07-28 MCP protocol skipped the Host check."
---

# GHSA-7h6f-8rq9-53cw: Modern protocol requests skip the DNS rebinding Host check

## What happened
ToolHive routed well-formed modern protocol requests straight to its own dispatcher, bypassing the SDK handler that performed the DNS rebinding Host check.

## Relevance to nauth
nauth's Host check is protocol-independent. No action needed.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-7h6f-8rq9-53cw
