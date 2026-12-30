---
id: GHSA-f7j6-p4qx-gq99
project: authlib
category: python-web
published: 2026-11-05
severity: high
cvss: 7.4
affected: ">= 1.3.1, <= 1.9.4"
fixed: "1.9.5"
class: algorithm confusion (HMAC with public key)
relevance: medium
summary: "OpenSSH keys with a tab separator and OpenSSH certificates are accepted as HMAC secrets"
---

# GHSA-f7j6-p4qx-gq99: OpenSSH keys with a tab separator and OpenSSH certificates are accepted as HMAC secrets

## What happened
The public-key-as-HMAC-secret check only matched ssh-rsa or ssh-ed25519 followed by a space, so OpenSSH keys with a tab separator and OpenSSH certificates could be used as HMAC secrets to forge tokens.

## Relevance to nauth
nauth implements its own OAuth 2.1 server and OIDC client in Rust (src/gateway/oauth.rs, src/gateway/login.rs) rather than Authlib, so this is a same-bug-class check rather than an exposure.

## References
- https://github.com/authlib/authlib/security/advisories/GHSA-f7j6-p4qx-gq99
