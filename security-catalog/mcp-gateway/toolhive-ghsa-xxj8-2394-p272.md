---
id: GHSA-xxj8-2394-p272
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-14
severity: medium
cvss: 4.2
affected: ">= 0.6.8, <= 0.79.1"
fixed: "0.80.0"
class: credential misrouting
relevance: low
summary: "In discovered mode, vMCP ignored per-backend auth overrides and sent the workload's credential to every backend."
---

# GHSA-xxj8-2394-p272: vMCP discovered mode ignores per-backend auth overrides and sends the workload's credential

## What happened
With outgoing auth source discovered (the default), vMCP used the workload's external auth configuration for all backends, so backends configured with their own credentials instead received the workload credential.

## Relevance to nauth
nauth sends no credentials upstream other than its signed JWT. Not applicable.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-xxj8-2394-p272
