---
id: GHSA-mr62-rhg7-9m4v
project: Archestra
category: mcp-gateway
published: 2026-10-14
severity: medium
cvss: 5.9
affected: ">= platform-v1.0.48, < platform-v1.3.73"
fixed: platform-v1.3.73
class: policy bypass
relevance: low
summary: "The human-approval gate never fired when an exception policy had been added before it."
---

# GHSA-mr62-rhg7-9m4v: Human-approval gate never fires when an exception policy was added before the gate

## What happened
Tool policies were fetched without ordering and the first matching specific policy decided, so an earlier exception policy short-circuited the approval requirement.

## Relevance to nauth
Not applicable to nauth.

## References
- https://github.com/archestra-ai/archestra/security/advisories/GHSA-mr62-rhg7-9m4v
