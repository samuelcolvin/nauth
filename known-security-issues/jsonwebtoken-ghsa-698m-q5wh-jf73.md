---
id: GHSA-698m-q5wh-jf73
project: jsonwebtoken
category: nauth-dependency
published: 2026-11-13
severity: high
cvss: 7.4
affected: <= 11.1.0
fixed: unknown (advisory lists no patched version; 12.0.0 source rejects empty secrets)
class: JWT signature forgery (empty key)
relevance: medium
summary: "jsonwebtoken <= 11.1.0 accepted zero-length HMAC keys, so tokens signed with an empty key verified; locked 12.0.0 is not affected"
---

# GHSA-698m-q5wh-jf73: HS256/384/512 verification accepts an empty HMAC key

## What happened
`DecodingKey::from_secret` and symmetric (`kty=oct`) JWKs accepted a zero-length key, so HMAC verification ran with an empty key and any token forged with an empty key passed. This matters when a secret is unset by misconfiguration, or when a JWKS has an `oct` entry with an empty `k` that a token's `kid` selects. The advisory lists versions up to 11.1.0 as affected.

## Relevance to nauth
jsonwebtoken 12.0.0 is locked; it is outside the affected range and its decoding.rs rejects empty secrets. nauth only verifies RS256 tokens with RSA components and never builds HMAC decoding keys, so the vulnerable path is not used. (Locked version: 12.0.0.)

## References
- https://github.com/Keats/jsonwebtoken/security/advisories/GHSA-698m-q5wh-jf73
