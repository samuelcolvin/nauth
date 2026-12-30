---
id: GHSA-698m-q5wh-jf73
project: jsonwebtoken (Rust crate)
category: mcp-oauth-jwt
published: 2026-11-13
severity: high
cvss: 7.4
affected: jsonwebtoken <= 11.1.0
fixed: unknown
class: JWT algorithm / key-type confusion
relevance: medium
summary: "HS256/384/512 verify accepts an empty HMAC key (from_secret and oct JWK k='') enabling token forgery"
---

# GHSA-698m-q5wh-jf73: HS256/384/512 verify accepts an empty HMAC key (from_secret and oct JWK k='') enabling token forgery

## What happened
The jsonwebtoken (Rust crate) advisory "HS256/384/512 verify accepts an empty HMAC key (from_secret and oct JWK k='') enabling token forgery" was published on 2026-11-13. jsonwebtoken builds an HMAC verifier from a caller secret (DecodingKey::from_secret) or from a symmetric (kty=oct) JWK (DecodingKey::from_jwk) and never rejects a zero-length key. Verification computes HMAC(key=b"", signing_input), so any token forged with an empty key is accepted. Unauthenticated; no secret required. Same class as fast-jwt CVE-2026-44351 (CVSS 9.1), ruby-jwt CVE-2026-45363, PyJWT GHSA-pxh4. from_secret(secret) → DecodingKeyKind::SecretOrDer(secret.to_vec()) — "" kept as b"". Affected: jsonwebtoken <= 11.1.0. Fixed: unknown.

## Relevance to nauth
nauth no longer depends on this crate (it is not in Cargo.lock) and has no HMAC verification of JWTs: `jwt::verify` (src/jwt.rs) takes an RSA modulus and exponent and pins RS256, as does the header check in src/gateway/login.rs, so an HS256 token is rejected before any key is used.

## References
- https://github.com/advisories/GHSA-698m-q5wh-jf73
- https://github.com/Keats/jsonwebtoken/security/advisories/GHSA-698m-q5wh-jf73
