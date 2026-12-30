---
id: GHSA-xjwv-fw68-2chh
project: authlib
category: python-web
published: 2026-11-17
severity: medium
cvss: 4.8
affected: ">= 1.0.0, <= 1.9.8"
fixed: "1.9.9"
class: client authentication bypass
relevance: medium
summary: "Confidential clients can authenticate with their client_id only on endpoints that accept the none method"
---

# GHSA-xjwv-fw68-2chh: Confidential clients can authenticate with their client_id only on endpoints that accept the none method

## What happened
Confidential clients could authenticate with only their client_id (method none) on revocation, introspection and device authorization endpoints.

## Relevance to nauth
nauth implements its own OAuth 2.1 server and OIDC client in Rust (src/gateway/oauth.rs, src/gateway/login.rs) rather than Authlib, so this is a same-bug-class check rather than an exposure. nauth's token endpoint should apply each client's registered auth method on every endpoint.

## References
- https://github.com/authlib/authlib/security/advisories/GHSA-xjwv-fw68-2chh
