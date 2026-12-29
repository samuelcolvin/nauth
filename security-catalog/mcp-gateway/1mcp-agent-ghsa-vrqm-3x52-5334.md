---
id: GHSA-vrqm-3x52-5334
project: 1MCP agent
category: mcp-gateway
published: 2026-11-18
severity: high
cvss: 8.1
affected: "@1mcp/agent >= 0.31.0-beta1, <= 0.39.8; @1mcp/agent >= 0.40.0-beta.0, <= 0.40.0-beta.2"
fixed: "@1mcp/agent 0.39.9; @1mcp/agent unknown"
class: auth bypass via loopback trust behind reverse proxy
relevance: high
summary: "The runtime issued full-scope tokens to loopback callers, and a same-host reverse proxy made remote callers look local."
---

# GHSA-vrqm-3x52-5334: CLI token issuance behind a same-host reverse proxy

## What happened
Token issuance trusted the connection's source address; behind a reverse proxy on the same host every request arrived from 127.0.0.1, so remote users obtained full-scope tokens.

## Relevance to nauth
Directly relevant to the application behind nauth: every request nauth forwards comes from loopback, so the upstream must never treat loopback as trusted. nauth's own loopback exception is only GET /.well-known/jwks.json, which is answered whatever the host. Consider saying this in the README for upstream authors.

## References
- https://github.com/1mcp-app/agent/security/advisories/GHSA-vrqm-3x52-5334
