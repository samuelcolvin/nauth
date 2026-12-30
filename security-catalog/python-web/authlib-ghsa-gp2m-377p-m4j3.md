---
id: GHSA-gp2m-377p-m4j3
project: authlib
category: python-web
published: 2026-11-03
severity: high
cvss: 7.7
affected: "<= 1.9.2"
fixed: "1.9.3"
class: "XSS (javascript: redirect URI)"
relevance: medium
summary: "OIDC Web clients can register `javascript:` redirect URIs, causing same-origin XSS through `response_mode=form_post`"
---

# GHSA-gp2m-377p-m4j3: OIDC Web clients can register `javascript:` redirect URIs, causing same-origin XSS through `response_mode=form_post`

## What happened
OIDC web clients could register javascript: redirect URIs; with response_mode=form_post the URI was placed in a form action, giving same-origin XSS on the authorization server.

## Relevance to nauth
nauth implements its own OAuth 2.1 server and OIDC client in Rust (src/gateway/oauth.rs, src/gateway/login.rs) rather than Authlib, so this is a same-bug-class check rather than an exposure. nauth's redirect URI validation (src/gateway/oauth.rs) allows only https or loopback http, which blocks javascript:.

## References
- https://github.com/authlib/authlib/security/advisories/GHSA-gp2m-377p-m4j3
