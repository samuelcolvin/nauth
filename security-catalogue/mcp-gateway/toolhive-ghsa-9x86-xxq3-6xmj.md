---
id: GHSA-9x86-xxq3-6xmj
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-01
severity: low
cvss: 3.1
affected: "< 0.72.0"
fixed: "0.72.0"
class: origin check disabled
relevance: low
summary: "Binding to a non-loopback address turned off the Origin check with no way to re-enable it."
---

# GHSA-9x86-xxq3-6xmj: Non-loopback bind turns the Origin check off and no flag can turn it on

## What happened
thv serve on 0.0.0.0 could not determine allowed origins and passed every request.

## Relevance to nauth
nauth derives allowed origin from site.url regardless of bind address. No action needed.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-9x86-xxq3-6xmj
