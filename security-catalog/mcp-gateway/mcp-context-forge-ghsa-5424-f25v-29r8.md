---
id: GHSA-5424-f25v-29r8
project: IBM ContextForge MCP Gateway
category: mcp-gateway
published: 2026-08-24
severity: high
cvss: 8.9
affected: "<= 1.0.6"
fixed: "1.0.7"
class: hardcoded secret / auth bypass
relevance: medium
summary: "The default environment accepted the predictable JWT signing key 'changeme', allowing forged tokens."
---

# GHSA-5424-f25v-29r8: ContextForge MCP Gateway: predictable default JWT signing key ("changeme") accepted in the default environment enables authentication bypass

## What happened
ContextForge accepted the placeholder signing key changeme in its default environment, so anyone could mint valid JWTs and bypass authentication on deployments that kept the default.

## Relevance to nauth
nauth derives all keys from NAUTH_SECRET, which the operator generates with nauth secret. Check that nauth refuses to start with an empty, short or example secret, including the one in examples/ and docs.

## References
- https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-5424-f25v-29r8
