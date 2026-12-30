---
id: GHSA-8cj9-p42v-64gg
project: authlib
category: python-web
published: 2026-11-16
severity: high
cvss: 7.5
affected: ">= 1.0.0, < 1.9.7"
fixed: "1.9.7"
class: DoS (unbounded JWE recipients)
relevance: low
summary: "authlib.jose: unbounded JWE JSON `recipients` array forces one RSA private-key decryption per entry (CPU DoS)"
---

# GHSA-8cj9-p42v-64gg: authlib.jose: unbounded JWE JSON `recipients` array forces one RSA private-key decryption per entry (CPU DoS)

## What happened
JWE JSON deserialization tried an RSA decryption for every entry in an unbounded recipients array, enabling CPU exhaustion.

## Relevance to nauth
nauth implements its own OAuth 2.1 server and OIDC client in Rust (src/gateway/oauth.rs, src/gateway/login.rs) rather than Authlib, so this is a same-bug-class check rather than an exposure.

## References
- https://github.com/authlib/authlib/security/advisories/GHSA-8cj9-p42v-64gg
