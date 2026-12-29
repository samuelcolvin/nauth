---
id: GHSA-55rq-jr76-669m
project: jwcrypto
category: mcp-oauth-jwt
published: 2026-12-02
severity: medium
cvss: 5.3
affected: jwcrypto <= 1.6.1
fixed: unknown
class: resource exhaustion in JOSE parsing
relevance: low
summary: "JWS `verify()` re-encodes and hashes the whole payload for every entry in `signatures`, so verification is quadratic in token size (CPU exhaustion without a valid signature)"
---

# GHSA-55rq-jr76-669m: JWS `verify()` re-encodes and hashes the whole payload for every entry in `signatures`, so verification is quadratic in token size (CPU exhaustion without a valid signature)

## What happened
The jwcrypto advisory "JWS `verify()` re-encodes and hashes the whole payload for every entry in `signatures`, so verification is quadratic in token size (CPU exhaustion without a valid signature)" was published on 2026-12-02. For a JWS in general JSON serialization, JWS.verify() tries every entry of signatures, with no limit, and each attempt base64-encodes the full payload again and hashes it. A token with payload P and N signature entries costs O(N·P), and an entry can be as small as {"header":{"alg":"RS256"},"signature":""}. In 1.6.1, a 1 MiB token takes 9.3 s to reject (a normal 1 MiB token takes 0.01 s), and 2 MiB takes 45 s. The attacker needs no valid signature, only the verifier's key type. The same token is accepted by jwt.JWT(jwt=..., key=...). Affected: jwcrypto <= 1.6.1. Fixed: unknown.

## Relevance to nauth
nauth parses only Google ID tokens (compact JWS, RS256) with its own `jwt::verify` (src/jwt.rs), after the token comes back from Google's token endpoint over TLS, so attacker-shaped JOSE input does not reach it. No JWE, JSON serialization or compression is used.

## References
- https://github.com/advisories/GHSA-55rq-jr76-669m
- https://github.com/latchset/jwcrypto/security/advisories/GHSA-55rq-jr76-669m
