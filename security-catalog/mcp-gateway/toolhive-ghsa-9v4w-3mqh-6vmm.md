---
id: GHSA-9v4w-3mqh-6vmm
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-09-08
severity: medium
cvss: 6.5
affected: ">= 0.2.1, < 0.47.0"
fixed: "0.47.0"
class: filter bypass (BOM)
relevance: low
summary: "A UTF-8 byte order mark bypassed the tool allowlist in both directions."
---

# GHSA-9v4w-3mqh-6vmm: Protection mechanism failure: a three-byte UTF-8 BOM bypasses the tool allowlist in both directions

## What happened
Bodies starting with a BOM failed ToolHive's JSON parse, so filtering was skipped, while backends accepted them.

## Relevance to nauth
Not applicable to nauth.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-9v4w-3mqh-6vmm
