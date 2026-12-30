---
id: GHSA-5mqf-4prf-9r2m
project: authlib
category: python-web
published: 2026-11-16
severity: medium
cvss: 5.3
affected: ">= 1.0.0, < 1.9.8"
fixed: "1.9.8"
class: message forgery (JWE ECDH-1PU)
relevance: low
summary: "authlib.jose ECDH-1PU+A*KW: decryption accepts any 'enc', so a co-recipient can forge messages that other recipients accept as sent by the original sender"
---

# GHSA-5mqf-4prf-9r2m: authlib.jose ECDH-1PU+A*KW: decryption accepts any "enc", so a co-recipient can forge messages that other recipients accept as sent by the original sender

## What happened
ECDH-1PU key-wrap decryption accepted any content encryption algorithm, letting a co-recipient forge messages that other recipients would attribute to the original sender.

## Relevance to nauth
nauth implements its own OAuth 2.1 server and OIDC client in Rust (src/gateway/oauth.rs, src/gateway/login.rs) rather than Authlib, so this is a same-bug-class check rather than an exposure.

## References
- https://github.com/authlib/authlib/security/advisories/GHSA-5mqf-4prf-9r2m
