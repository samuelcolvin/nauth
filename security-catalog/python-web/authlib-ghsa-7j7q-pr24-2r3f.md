---
id: GHSA-7j7q-pr24-2r3f
project: authlib
category: python-web
published: 2026-12-02
severity: high
cvss: 7.5
affected: ">= 1.0.0, < 1.9.11"
fixed: 1.9.11,
class: DoS (unbounded signatures)
relevance: low
summary: "authlib.jose: JWS JSON deserialization verifies an unbounded number of `signatures`, each re-hashing the full payload (CPU DoS)"
---

# GHSA-7j7q-pr24-2r3f: authlib.jose: JWS JSON deserialization verifies an unbounded number of `signatures`, each re-hashing the full payload (CPU DoS)

## What happened
JWS JSON deserialization verified any number of signatures, re-hashing the full payload each time, so one token could burn a lot of CPU.

## Relevance to nauth
nauth implements its own OAuth 2.1 server and OIDC client in Rust (src/gateway/oauth.rs, src/gateway/login.rs) rather than Authlib, so this is a same-bug-class check rather than an exposure.

## References
- https://github.com/authlib/authlib/security/advisories/GHSA-7j7q-pr24-2r3f
