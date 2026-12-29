---
id: GHSA-5qvc-p8pv-v4rr
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-11-30
severity: medium
cvss: 5.9
affected: ">= 0.8.0, < 0.71.0"
fixed: "0.71.0"
class: denial of service
relevance: low
summary: "DCR accepted unbounded repeated grant_types and response_types."
---

# GHSA-5qvc-p8pv-v4rr: Unbounded response_types in DCR lets unauthenticated callers OOM vMCP

## What happened
Unauthenticated registration requests with huge arrays caused memory exhaustion.

## Relevance to nauth
nauth validates grant_types against a fixed set and caps redirect_uris at 10; the body size limit bounds the rest. No action needed.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-5qvc-p8pv-v4rr
