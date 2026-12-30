---
id: GHSA-9qr6-8289-9j56
project: authlib
category: python-web
published: 2026-11-04
severity: medium
cvss: 5.9
affected: ">= 1.9.0, <= 1.9.3"
fixed: "1.9.4"
class: cross-tenant token issuance
relevance: low
summary: "ID-JAG grant resolves the user from sub alone, so one trusted IdP can obtain tokens for another organization's users"
---

# GHSA-9qr6-8289-9j56: ID-JAG grant resolves the user from sub alone, so one trusted IdP can obtain tokens for another organization's users

## What happened
The ID-JAG grant looked up users by sub alone, ignoring which IdP issued the assertion, so one trusted IdP could obtain tokens for another organization's users.

## Relevance to nauth
nauth implements its own OAuth 2.1 server and OIDC client in Rust (src/gateway/oauth.rs, src/gateway/login.rs) rather than Authlib, so this is a same-bug-class check rather than an exposure. Same lesson for nauth's Google/GitHub sign-in: identities must be keyed by issuer plus subject, not subject or email alone.

## References
- https://github.com/authlib/authlib/security/advisories/GHSA-9qr6-8289-9j56
