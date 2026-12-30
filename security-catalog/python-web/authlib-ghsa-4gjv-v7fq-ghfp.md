---
id: GHSA-4gjv-v7fq-ghfp
project: authlib
category: python-web
published: 2026-11-16
severity: medium
cvss: 6.8
affected: "< 1.9.8"
fixed: "1.9.8"
class: client impersonation (empty secret)
relevance: low
summary: "OAuth 1.0 server accepts HMAC-SHA1 / PLAINTEXT signatures made with an empty client secret, allowing impersonation of RSA-SHA1 clients"
---

# GHSA-4gjv-v7fq-ghfp: OAuth 1.0 server accepts HMAC-SHA1 / PLAINTEXT signatures made with an empty client secret, allowing impersonation of RSA-SHA1 clients

## What happened
The OAuth 1.0 provider verified HMAC-SHA1 and PLAINTEXT signatures with an empty secret for RSA-SHA1 clients that have none, so anyone could impersonate them.

## Relevance to nauth
nauth implements its own OAuth 2.1 server and OIDC client in Rust (src/gateway/oauth.rs, src/gateway/login.rs) rather than Authlib, so this is a same-bug-class check rather than an exposure.

## References
- https://github.com/authlib/authlib/security/advisories/GHSA-4gjv-v7fq-ghfp
