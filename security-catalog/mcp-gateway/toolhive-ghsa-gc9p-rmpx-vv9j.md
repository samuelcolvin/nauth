---
id: GHSA-gc9p-rmpx-vv9j
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-09-08
severity: critical
cvss: 9.1
affected: ">= 0.3.0, < 0.47.0"
fixed: "0.47.0"
class: auth bypass (nil middleware)
relevance: high
summary: "Workloads created through the API with OIDC configured ran unauthenticated because the auth middleware received nil."
---

# GHSA-gc9p-rmpx-vv9j: Workloads created via the API with OIDC configured run unauthenticated — the auth middleware receives a literal nil

## What happened
The API path that created workloads passed a nil authentication configuration to the middleware, which then allowed everything, although the workload appeared to have OIDC enabled.

## Relevance to nauth
Same lesson as Docker MCP Gateway CVE-2026-76092: a missing auth configuration must be a startup error, never pass-through. Check how src/gateway/auth.rs behaves if no login method or no users are configured.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-gc9p-rmpx-vv9j
