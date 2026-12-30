---
id: GHSA-2mw8-rwrm-44hv
project: authlib
category: python-web
published: 2026-12-16
severity: medium
cvss: 5.9
affected: "< 1.9.12"
fixed: "1.9.12"
class: signature bypass (OAuth 1 base string)
relevance: low
summary: "OAuth 1 signed requests can be replayed or changed without breaking the signature"
---

# GHSA-2mw8-rwrm-44hv: OAuth 1 signed requests can be replayed or changed without breaking the signature

## What happened
Authlib's OAuth 1 servers built the signature base string incorrectly, so captured signed requests could be replayed or altered without invalidating the signature.

## Relevance to nauth
nauth implements its own OAuth 2.1 server and OIDC client in Rust (src/gateway/oauth.rs, src/gateway/login.rs) rather than Authlib, so this is a same-bug-class check rather than an exposure. nauth does not implement OAuth 1.

## References
- https://github.com/authlib/authlib/security/advisories/GHSA-2mw8-rwrm-44hv
