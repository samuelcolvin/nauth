---
id: GHSA-hxq2-5h3j-jqjv
project: IBM ContextForge MCP Gateway
category: mcp-gateway
published: 2026-08-25
severity: medium
cvss: unknown
affected: "< v1.0.5"
fixed: v1.0.5
class: session / token expiry
relevance: high
summary: "Cached session auth contexts ignored the JWT exp claim, so expired tokens were accepted within the reuse TTL."
---

# GHSA-hxq2-5h3j-jqjv: Session auth-context reuse ignores JWT exp — expired JWT replayable within session_auth_reuse_ttl

## What happened
With session auth-context reuse enabled, the cached context's lifetime was a fixed TTL from caching time, not bounded by the token's own expiry. A JWT past its exp could keep authenticating requests on that session until the TTL ran out.

## Relevance to nauth
Directly relevant to nauth's rechecking of long-lived connections (src/gateway/proxy.rs Recheck every 60 s) and any credential caching in src/gateway/auth.rs: cached validity must never outlive the credential's own expiry or revocation. Verify the recheck consults expiry and revocation, and that any cache window is short and bounded by exp.

## References
- https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-hxq2-5h3j-jqjv
