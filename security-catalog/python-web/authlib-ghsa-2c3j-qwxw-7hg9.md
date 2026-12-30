---
id: GHSA-2c3j-qwxw-7hg9
project: authlib
category: python-web
published: 2026-12-02
severity: medium
cvss: 4.2
affected: ">= 0.13, <= 1.9.11"
fixed: "1.9.11"
class: login CSRF (missing state check)
relevance: low
summary: "OAuth2Client.fetch_token(authorization_response=...) skips the state check when the callback has no code and falls back to the client_credentials grant (login CSRF in the documented low-level client flow)"
---

# GHSA-2c3j-qwxw-7hg9: OAuth2Client.fetch_token(authorization_response=...) skips the state check when the callback has no code and falls back to the client_credentials grant (login CSRF in the documented low-level client flow)

## What happened
OAuth2Client.fetch_token(authorization_response=...) skipped the state check when the callback had no code and fell back to client_credentials, allowing login CSRF in the low-level client flow.

## Relevance to nauth
nauth implements its own OAuth 2.1 server and OIDC client in Rust (src/gateway/oauth.rs, src/gateway/login.rs) rather than Authlib, so this is a same-bug-class check rather than an exposure.

## References
- https://github.com/authlib/authlib/security/advisories/GHSA-2c3j-qwxw-7hg9
