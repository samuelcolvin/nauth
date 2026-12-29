---
id: GHSA-v6h2-qj3f-2h6v
project: go-jose
category: mcp-oauth-jwt
published: 2026-10-30
severity: medium
cvss: unknown
affected: github.com/go-jose/go-jose/v4 <= 4.1.6; github.com/go-jose/go-jose/v3 all
fixed: github.com/go-jose/go-jose/v4 v4.1.7
class: resource exhaustion in JOSE parsing
relevance: low
summary: "Denial of service when verifying certificates"
---

# GHSA-v6h2-qj3f-2h6v: Denial of service when verifying certificates

## What happened
The go-jose advisory "Denial of service when verifying certificates" was published on 2026-10-30. An RSA key with a large modulus inside a certificate chain in the "x5c" header can cause applications that call Header.Certificates() to consume excess CPU. go-jose does not check for bounds on RSA modulus before verifying certificates. Affected: github.com/go-jose/go-jose/v4 <= 4.1.6; github.com/go-jose/go-jose/v3 all. Fixed: github.com/go-jose/go-jose/v4 v4.1.7.

## Relevance to nauth
nauth parses only Google ID tokens (compact JWS, RS256) with its own `jwt::verify` (src/jwt.rs), after the token comes back from Google's token endpoint over TLS, so attacker-shaped JOSE input does not reach it. No JWE, JSON serialization or compression is used.

## References
- https://github.com/advisories/GHSA-v6h2-qj3f-2h6v
- https://github.com/go-jose/go-jose/security/advisories/GHSA-v6h2-qj3f-2h6v
