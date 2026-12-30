---
id: GHSA-pxh4-856f-4h89
project: PyJWT
category: mcp-oauth-jwt
published: 2026-10-22
severity: high
cvss: 7.4
affected: pyjwt <= 2.13.0
fixed: pyjwt 2.14.0
class: JWT algorithm / key-type confusion
relevance: low
summary: "PyJWT: HS256/384/512 verify accepts empty HMAC key via oct JWK (PyJWK/PyJWKClient) enabling token forgery"
---

# GHSA-pxh4-856f-4h89: PyJWT: HS256/384/512 verify accepts empty HMAC key via oct JWK (PyJWK/PyJWKClient) enabling token forgery

## What happened
The PyJWT advisory "PyJWT: HS256/384/512 verify accepts empty HMAC key via oct JWK (PyJWK/PyJWKClient) enabling token forgery" was published on 2026-10-22. HMACAlgorithm.from_jwk accepts a symmetric (kty=oct) JWK whose k value is the empty string and returns a zero-length key without raising. When a token is then verified with that key object (a PyJWK, or a PyJWK resolved by PyJWKSet / PyJWKClient), the HMAC verifier computes HMAC(key=b"", signing_input) and accepts any token an attacker forged with the same empty key. The attacker needs no secret knowledge: they reproduce the digest locally with an empty key and set the token's kid to the empty-k JWK. Affected: pyjwt <= 2.13.0. Fixed: pyjwt 2.14.0.

## Relevance to nauth
nauth signs only RS256 (src/gateway/identity.rs) and, when it verifies Google ID tokens, `jwt::verify` (src/jwt.rs) rejects any header alg other than RS256 and verifies with the RSA modulus and exponent of the JWK through aws-lc-rs, so no HMAC or JWK-derived key path is reachable. Keep the algorithm pinned on both checks.

## References
- https://github.com/advisories/GHSA-pxh4-856f-4h89
- https://github.com/jpadilla/pyjwt/security/advisories/GHSA-pxh4-856f-4h89
- https://github.com/jpadilla/pyjwt/commit/af8181ca0bec5e6b372fbba9afbe23702b787ceb
- https://github.com/jpadilla/pyjwt/releases/tag/2.14.0
