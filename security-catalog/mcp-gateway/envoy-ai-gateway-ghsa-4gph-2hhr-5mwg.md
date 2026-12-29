---
id: GHSA-4gph-2hhr-5mwg
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-05-13
severity: medium
cvss: unknown
affected: "< v0.6.0"
fixed: ">= v0.6.0"
class: MCP message smuggling (parser differential)
relevance: medium
summary: "A JSON-RPC parsing differential let MCP messages be altered so downstream authorization was bypassed."
---

# GHSA-4gph-2hhr-5mwg: Envoy AI Proxy - MCP Message Smuggling Vulnerability

## What happened
The gateway's JSON-RPC handling did not follow the specification exactly, so a message could be read one way by the gateway and another by the backend, letting attackers smuggle calls past authorization layers.

## Relevance to nauth
nauth does not parse MCP bodies, so it cannot disagree with the upstream about them; this is a reason to keep it that way.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-4gph-2hhr-5mwg
- https://osv.dev/vulnerability/GHSA-4gph-2hhr-5mwg
