---
id: GHSA-pmc3-89c8-mxr6
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-11
severity: medium
cvss: 5.9
affected: ">= 0.50.0, <= 0.78.1"
fixed: "0.79.0"
class: denial of service
relevance: low
summary: "Pending device logins were unbounded, so unauthenticated users could exhaust auth server memory."
---

# GHSA-pmc3-89c8-mxr6: Unbounded pending device logins in the auth server allow unauthenticated OOM

## What happened
With the device authorization grant enabled, each accepted user code submission stored a pending login without a cap.

## Relevance to nauth
nauth has no device grant. Not applicable.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-pmc3-89c8-mxr6
