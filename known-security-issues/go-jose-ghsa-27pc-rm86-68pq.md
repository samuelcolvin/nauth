---
id: GHSA-27pc-rm86-68pq
project: go-jose
category: mcp-oauth-jwt
published: 2026-10-30
severity: low
cvss: unknown
affected: github.com/go-jose/go-jose/v4 <= v4.1.6; github.com/go-jose/go-jose/v3 all
fixed: github.com/go-jose/go-jose/v4 v4.1.7
class: resource exhaustion in JOSE parsing
relevance: low
summary: "Panic on JWT claim matching an embedded unexported field"
---

# GHSA-27pc-rm86-68pq: Panic on JWT claim matching an embedded unexported field

## What happened
The go-jose advisory "Panic on JWT claim matching an embedded unexported field" was published on 2026-10-30. The go-jose json fork of json panics when decoding a JWT claim that names a field promoted from an embedded unexported type: either a nil pointer to an unexported struct or an unexported non-struct type. We port Go 1.10's encoding/json behavior: decoding returns an error when it cannot allocate a nil embedded pointer to an unexported struct, and embedded unexported non-struct types are ignored. Embedded unexported structs keep working as before. Affected: github.com/go-jose/go-jose/v4 <= v4.1.6; github.com/go-jose/go-jose/v3 all. Fixed: github.com/go-jose/go-jose/v4 v4.1.7.

## Relevance to nauth
nauth parses only Google ID tokens (compact JWS, RS256) with its own `jwt::verify` (src/jwt.rs), after the token comes back from Google's token endpoint over TLS, so attacker-shaped JOSE input does not reach it. No JWE, JSON serialization or compression is used.

## References
- https://github.com/advisories/GHSA-27pc-rm86-68pq
- https://github.com/go-jose/go-jose/security/advisories/GHSA-27pc-rm86-68pq
