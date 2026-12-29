---
id: GHSA-r633-ppfp-jgj6
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-09-22
severity: medium
cvss: 4.3
affected: ">= 0.40.0, < 0.51.0"
fixed: "0.51.0"
class: authorization bypass
relevance: low
summary: "Modern protocol resource subscriptions bypassed per-resource authorization."
---

# GHSA-r633-ppfp-jgj6: Modern resource subscriptions bypass per-resource authorization

## What happened
The authorization middleware treated subscriptions/listen as not needing per-resource checks, so subscribers received updates for resources they could not read.

## Relevance to nauth
nauth does not authorize MCP methods. Not applicable.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-r633-ppfp-jgj6
