---
id: GHSA-3x83-9r4x-q3px
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-09-27
severity: medium
cvss: 6.5
affected: 0.4.0 to 0.7.0
fixed: "1.0.0"
class: secret exposure
relevance: low
summary: "MCP backend API keys were embedded in plaintext in generated HTTPRoute resources."
---

# GHSA-3x83-9r4x-q3px: MCP backend API key written plaintext into HTTPRoute spec

## What happened
The controller resolved API key secrets and wrote them into the generated route spec, exposing them to anyone who could read routes.

## Relevance to nauth
nauth does not inject upstream credentials. Not applicable.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-3x83-9r4x-q3px
