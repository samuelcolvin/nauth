---
id: GHSA-6mp9-8xrw-74r4
project: go-jose
category: mcp-oauth-jwt
published: 2026-09-04
severity: high
cvss: unknown
affected: github.com/go-jose/go-jose/v4 < v4.1.5
fixed: github.com/go-jose/go-jose/v4 v4.1.4
class: JWE / JOSE cryptography
relevance: low
summary: "Panics in JSON parsing and CBC-HMAC processing"
---

# GHSA-6mp9-8xrw-74r4: Panics in JSON parsing and CBC-HMAC processing

## What happened
The go-jose advisory "Panics in JSON parsing and CBC-HMAC processing" was published on 2026-09-04. https://github.com/go-jose/go-jose/releases/tag/v4.1.5 Affected: github.com/go-jose/go-jose/v4 < v4.1.5. Fixed: github.com/go-jose/go-jose/v4 v4.1.4.

## Relevance to nauth
nauth uses no JWE. It seals its own state with AEAD from aws-lc-rs in src/crypto.rs; the relevant check is that a failed tag check always rejects, which the truncation test in src/crypto.rs covers.

## References
- https://github.com/advisories/GHSA-6mp9-8xrw-74r4
- https://github.com/go-jose/go-jose/security/advisories/GHSA-6mp9-8xrw-74r4
