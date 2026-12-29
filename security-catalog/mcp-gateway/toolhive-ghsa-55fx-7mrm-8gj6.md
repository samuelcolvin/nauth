---
id: GHSA-55fx-7mrm-8gj6
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-14
severity: medium
cvss: 5.9
affected: ">= 0.8.1, <= 0.79.1"
fixed: "0.80.0"
class: denial of service
relevance: low
summary: "The embedded auth server's memory storage kept large request buffers alive through stored clients and authorizations."
---

# GHSA-55fx-7mrm-8gj6: Embedded auth server keeps large request data alive in stored clients and authorizations

## What happened
Stored values held references into request memory, so small stored fields pinned much larger allocations.

## Relevance to nauth
Not applicable to nauth's Rust store.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-55fx-7mrm-8gj6
