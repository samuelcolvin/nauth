---
id: GHSA-8rgq-f53x-rcp6
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-09-22
severity: medium
cvss: 4.3
affected: ">= 0.0.3, < 0.51.0"
fixed: "0.51.0"
class: authorization bypass
relevance: low
summary: "completion/complete bypassed prompt and resource authorization in direct proxies."
---

# GHSA-8rgq-f53x-rcp6: completion/complete bypasses prompt and resource authorization in direct proxies

## What happened
Completion requests were treated as always allowed, leaking information about prompts and resources the caller could not access.

## Relevance to nauth
Not applicable to nauth.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-8rgq-f53x-rcp6
