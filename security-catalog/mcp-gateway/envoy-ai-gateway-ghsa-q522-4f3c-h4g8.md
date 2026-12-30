---
id: GHSA-q522-4f3c-h4g8
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-10-07
severity: medium
cvss: 6.5
affected: "<= 1.1.0"
fixed: "1.2.0"
class: auth bypass (unverified JWT)
relevance: high
summary: "The MCP authorization filter evaluated scopes and claims from unverified JWTs when token validation was not configured."
---

# GHSA-q522-4f3c-h4g8: Envoy AI Gateway MCP authorization filter installs scope/claim rules without enforcing JWT validation, leading to anonymous and forged-token bypass

## What happened
Authorization rules were installed whenever configured, even if OAuth token validation was not, and the filter parsed claims with ParseUnverified. Anonymous callers could send forged unsigned tokens with whatever scopes the rules wanted. Tracked in the Go database as GO-2026-7120.

## Relevance to nauth
Relevant pattern: never read claims before verifying. nauth's bearer tokens are opaque and looked up in the store; the Google ID token path in src/gateway/login.rs must verify the signature and kid before using claims. Worth checking.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-q522-4f3c-h4g8
- https://pkg.go.dev/vuln/GO-2026-7120
