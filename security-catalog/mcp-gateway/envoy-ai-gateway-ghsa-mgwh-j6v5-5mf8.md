---
id: GHSA-mgwh-j6v5-5mf8
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-11-06
severity: high
cvss: 8.1
affected: "< 1.2.0"
fixed: "1.2.1"
class: trusted-header bypass
relevance: high
summary: "The MCP proxy listened on all interfaces, so callers could skip Envoy and send the trusted identity headers themselves."
---

# GHSA-mgwh-j6v5-5mf8: MCP proxy listens on all interfaces (`-mcpAddr :9856`), allowing the trusted-header frontend to be bypassed

## What happened
The external processor started the MCP proxy on :9856, all interfaces, although only the co-located Envoy should talk to it. Since the proxy trusts headers Envoy sets after authentication, anyone on the pod network could connect directly and forge them.

## Relevance to nauth
Exactly the trust model nauth asks of its upstream: the application must only accept the Nauth-Jwt-Assertion header from nauth. nauth mitigates by signing the JWT, so forging needs the private key, and by running the upstream on loopback. Check that the upstream started by nauth binds to loopback (src/upstream.rs) and that the README tells applications to verify the JWT signature rather than trusting the header.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-mgwh-j6v5-5mf8
