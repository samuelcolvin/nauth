---
id: GHSA-fv4m-7vqg-hg28
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-11
severity: medium
cvss: 4.2
affected: "<= 0.78.1"
fixed: "0.79.0"
class: session store confusion
relevance: low
summary: "Redis session records were shared across workloads, so a session id chose another workload's backend."
---

# GHSA-fv4m-7vqg-hg28: Redis session records are shared across workloads and bypass workload policy

## What happened
The client-supplied Mcp-Session-Id selected a Redis record and the request went to the backend URL stored there, without checking the record belonged to the current workload.

## Relevance to nauth
nauth never routes on Mcp-Session-Id. Not applicable.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-fv4m-7vqg-hg28
