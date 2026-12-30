---
id: GHSA-cg3f-7pqx-v33v
project: authlib
category: python-web
published: 2026-11-14
severity: medium
cvss: 4.8
affected: ">= 1.9.0, < 1.9.6"
fixed: "1.9.6"
class: missing proof of possession
relevance: low
summary: "IDJAGGrant accepts a key-bound ID-JAG without proof of possession"
---

# GHSA-cg3f-7pqx-v33v: IDJAGGrant accepts a key-bound ID-JAG without proof of possession

## What happened
The ID-JAG grant accepted key-bound assertions without requiring proof of possession of the bound key.

## Relevance to nauth
nauth implements its own OAuth 2.1 server and OIDC client in Rust (src/gateway/oauth.rs, src/gateway/login.rs) rather than Authlib, so this is a same-bug-class check rather than an exposure.

## References
- https://github.com/authlib/authlib/security/advisories/GHSA-cg3f-7pqx-v33v
