---
id: GHSA-29m3-89jf-3q5v
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-11-06
severity: medium
cvss: 6.5
affected: "<= 1.2.0"
fixed: "1.2.1"
class: denial of service
relevance: low
summary: "The controller buffered OAuth metadata responses without a size limit, letting a namespace user exhaust its memory."
---

# GHSA-29m3-89jf-3q5v: Controller Denial of Service via Unbounded OAuth Metadata Response Buffering

## What happened
A user who could create MCPRoute resources could point OAuth metadata discovery at a server returning an endless response, and the shared controller read it all into memory until it was killed.

## Relevance to nauth
nauth fetches only fixed identity-provider documents (Google JWKS in src/gateway/login.rs). Check those reads have a size limit and timeout.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-29m3-89jf-3q5v
