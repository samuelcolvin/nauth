---
id: GHSA-m2c6-99hj-c5q5
project: Higress
category: mcp-gateway
published: 2026-11-30
severity: medium
cvss: unknown
affected: "<= 2.2.5"
fixed: "2.2.6"
class: SSRF / credential reuse
relevance: medium
summary: "An untrusted request header could override MCP server configuration and attach another user's credentials."
---

# GHSA-m2c6-99hj-c5q5: MCP server config can be overridden by an untrusted request header and attached cross-user (non-blind SSRF / credential reuse)

## What happened
The MCP server feature let a request header influence the upstream connection configuration, and the resulting configuration could be shared across users, giving non-blind SSRF and use of credentials intended for someone else.

## Relevance to nauth
nauth never lets request headers choose the upstream; the upstream comes from configuration (src/upstream.rs). Keep it that way, including for X-Forwarded-Host, which nauth overwrites.

## References
- https://github.com/higress-group/higress/security/advisories/GHSA-m2c6-99hj-c5q5
