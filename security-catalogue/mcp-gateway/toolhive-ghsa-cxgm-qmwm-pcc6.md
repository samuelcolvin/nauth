---
id: GHSA-cxgm-qmwm-pcc6
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-01
severity: medium
cvss: 4.8
affected: ">= 0.2.1, < 0.72.0"
fixed: "0.72.0"
class: DNS rebinding check skipped
relevance: low
summary: "A RunConfig with an empty host made the loopback proxy skip its Origin check."
---

# GHSA-cxgm-qmwm-pcc6: RunConfig without host skips DNS-rebind Origin check on loopback proxy

## What happened
thv run --from-config with no host set disabled the DNS rebinding protection on the local MCP proxy.

## Relevance to nauth
nauth requires site.url in config and checks Host against it. No action needed.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-cxgm-qmwm-pcc6
