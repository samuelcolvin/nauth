---
id: GHSA-55gx-p285-xw7f
project: IBM ContextForge MCP Gateway
category: mcp-gateway
published: 2026-08-25
severity: high
cvss: unknown
affected: "< v1.0.5"
fixed: v1.0.5
class: broken object-level authorization
relevance: low
summary: "Any authenticated tenant could read other teams' plugin-binding policies, including secrets in their config."
---

# GHSA-55gx-p285-xw7f: Cross-tenant read of plugin-binding policies (BOLA) in ContextForge MCP Gateway

## What happened
Four list routes for plugin bindings returned every team's records to any non-admin user, exposing configuration dictionaries that often contain plugin secrets, plus creator emails.

## Relevance to nauth
nauth has no tenants or per-team objects. Low relevance.

## References
- https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-55gx-p285-xw7f
