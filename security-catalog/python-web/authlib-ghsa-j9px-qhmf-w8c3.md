---
id: GHSA-j9px-qhmf-w8c3
project: authlib
category: python-web
published: 2026-12-02
severity: high
cvss: 7.4
affected: ">= 1.7.0, < 1.9.11"
fixed: "1.9.11"
class: validation bypass (claims options mutated)
relevance: low
summary: "Authlib removes validate hooks from the caller's claims_options, so an application's custom ID token claim check only runs for the first token (OIDC provider also writes into the get_client_claims() dict)"
---

# GHSA-j9px-qhmf-w8c3: Authlib removes validate hooks from the caller's claims_options, so an application's custom ID token claim check only runs for the first token (OIDC provider also writes into the get_client_claims() dict)

## What happened
Authlib removed validate hooks from the caller's claims_options dict, so an app's custom ID token claim check ran only for the first token validated.

## Relevance to nauth
nauth implements its own OAuth 2.1 server and OIDC client in Rust (src/gateway/oauth.rs, src/gateway/login.rs) rather than Authlib, so this is a same-bug-class check rather than an exposure.

## References
- https://github.com/authlib/authlib/security/advisories/GHSA-j9px-qhmf-w8c3
