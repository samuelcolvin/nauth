---
id: GHSA-f3fg-34g9-v7jx
project: authlib
category: python-web
published: 2026-11-01
severity: high
cvss: 7.3
affected: ">= 1.9.0, <= 1.9.1"
fixed: "1.9.2"
class: scope escalation
relevance: low
summary: "Authlib ID-JAG issues access tokens beyond the scope signed by the identity provider"
---

# GHSA-f3fg-34g9-v7jx: Authlib ID-JAG issues access tokens beyond the scope signed by the identity provider

## What happened
The ID-JAG grant did not enforce the scope signed in the identity assertion, so a client could request broader scopes than the IdP granted.

## Relevance to nauth
nauth implements its own OAuth 2.1 server and OIDC client in Rust (src/gateway/oauth.rs, src/gateway/login.rs) rather than Authlib, so this is a same-bug-class check rather than an exposure.

## References
- https://github.com/authlib/authlib/security/advisories/GHSA-f3fg-34g9-v7jx
