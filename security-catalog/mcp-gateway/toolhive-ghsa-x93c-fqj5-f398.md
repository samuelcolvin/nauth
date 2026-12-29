---
id: GHSA-x93c-fqj5-f398
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-10-26
severity: medium
cvss: 4.2
affected: ">= 0.30.0, < 0.57.0"
fixed: "0.57.0"
class: session header fallback
relevance: low
summary: "Passthrough headers fell back to the session creator's values when a later request omitted them."
---

# GHSA-x93c-fqj5-f398: Passthrough headers fall back to the session creator's values when a request omits them

## What happened
With passthroughHeaders configured, a request without an allowlisted header was forwarded with the value from the request that created the session, letting one caller use another's header values.

## Relevance to nauth
nauth computes forwarded headers fresh for each request (to_upstream in src/headers.rs). No action needed.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-x93c-fqj5-f398
