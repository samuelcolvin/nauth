---
id: GHSA-r39w-98wm-9pp6
project: go-jose
category: mcp-oauth-jwt
published: 2026-10-30
severity: low
cvss: unknown
affected: github.com/go-jose/go-jose/v4 <= v4.1.6; github.com/go-jose/go-jose/v3 all
fixed: github.com/go-jose/go-jose/v4 v4.1.7
class: resource exhaustion in JOSE parsing
relevance: low
summary: "Panic during RSA JWK thumbprint processing"
---

# GHSA-r39w-98wm-9pp6: Panic during RSA JWK thumbprint processing

## What happened
The go-jose advisory "Panic during RSA JWK thumbprint processing" was published on 2026-10-30. (*JSONWebKey).Thumbprint panics with a nil pointer dereference when called on an RSA key whose exponent (e) is 0. Unmarshaling a JWK accepts such a key without error. Thumbprint does not validate RSA key parameters before encoding them. When the exponent is 0, its encoded form is empty, which leads to a nil pointer dereference in rsaThumbprintInput. Affected: github.com/go-jose/go-jose/v4 <= v4.1.6; github.com/go-jose/go-jose/v3 all. Fixed: github.com/go-jose/go-jose/v4 v4.1.7.

## Relevance to nauth
nauth parses only Google ID tokens (compact JWS, RS256) with its own `jwt::verify` (src/jwt.rs), after the token comes back from Google's token endpoint over TLS, so attacker-shaped JOSE input does not reach it. No JWE, JSON serialization or compression is used.

## References
- https://github.com/advisories/GHSA-r39w-98wm-9pp6
- https://github.com/go-jose/go-jose/security/advisories/GHSA-r39w-98wm-9pp6
