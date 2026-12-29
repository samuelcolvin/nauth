---
id: GHSA-4jx5-gxj3-xx54, CVE-2026-151060
project: Higress
category: mcp-gateway
published: 2026-11-30
severity: high
cvss: 7.6
affected: C++ basic-auth, hmac-auth or oauth 2.0.0 shipped through Higress 2.2.7; hmac-auth 2.0.1
fixed: 2.2.8 (basic-auth and oauth 2.0.1; hmac-auth 2.0.2)
class: identity header spoofing
relevance: high
summary: "Shipped basic-auth, hmac-auth and oauth plugins could keep a caller-supplied consumer identity header alongside the real one."
---

# GHSA-4jx5-gxj3-xx54: Previously shipped basic-auth, hmac-auth and oauth plugins can preserve a caller-supplied consumer identity

## What happened
After authenticating a caller, the plugins added the consumer identity header without first removing any copy the caller had sent. A downstream policy or backend that trusted the first value would see the attacker-chosen identity, letting a user with any valid credential act as another consumer.

## Relevance to nauth
This is the core risk nauth's header handling addresses. src/headers.rs to_upstream removes any client-sent Nauth-Jwt-Assertion before inserting its own and uses insert (not append), so only one value reaches the upstream. Keep a test that a client-supplied Nauth-Jwt-Assertion, in any letter case and repeated, never reaches the upstream.

## References
- https://github.com/higress-group/higress/security/advisories/GHSA-4jx5-gxj3-xx54
