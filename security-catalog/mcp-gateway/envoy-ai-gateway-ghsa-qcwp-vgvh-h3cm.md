---
id: GHSA-qcwp-vgvh-h3cm
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-10-07
severity: high
cvss: 7.5
affected: "<=1.1.0"
fixed: "1.2.0"
class: fail-open authorization
relevance: medium
summary: "Errors while evaluating CEL authorization rules on MCP routes silently skipped Deny rules."
---

# GHSA-qcwp-vgvh-h3cm: CEL evaluation errors in MCP authorization silently bypass Deny rules (Fail-Open behavior)

## What happened
When a CEL expression failed at runtime, the error branch ignored the failure and deny rules were not enforced, so requests that should have been refused were allowed.

## Relevance to nauth
nauth's checks should fail closed: any error while loading a user, token or session (store errors in src/gateway/auth.rs, src/gateway/oauth.rs) must refuse the request. Worth a review of error branches for fall-through to allow.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-qcwp-vgvh-h3cm
