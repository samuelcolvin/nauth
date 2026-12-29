---
id: GHSA-p9j4-2j95-j4rv
project: go-jose
category: mcp-oauth-jwt
published: 2026-10-30
severity: medium
cvss: unknown
affected: github.com/go-jose/go-jose/v4 <= v4.1.6; github.com/go-jose/go-jose/v3 all
fixed: github.com/go-jose/go-jose/v4 v4.1.7
class: JWE / JOSE cryptography
relevance: low
summary: "Unprotected JWE headers can override empty or null protected values"
---

# GHSA-p9j4-2j95-j4rv: Unprotected JWE headers can override empty or null protected values

## What happened
The go-jose advisory "Unprotected JWE headers can override empty or null protected values" was published on 2026-10-30. A third-party in possession of a valid JWE can, without modifying the JWE's protected header, control the value that go-jose exposes in JSONWebEncryption.Header for any field whose value in the protected header is "" or null. The vulnerability requires three things to be true: Affected: github.com/go-jose/go-jose/v4 <= v4.1.6; github.com/go-jose/go-jose/v3 all. Fixed: github.com/go-jose/go-jose/v4 v4.1.7.

## Relevance to nauth
nauth uses no JWE. It seals its own state with AEAD from aws-lc-rs in src/crypto.rs; the relevant check is that a failed tag check always rejects, which the truncation test in src/crypto.rs covers.

## References
- https://github.com/advisories/GHSA-p9j4-2j95-j4rv
- https://github.com/go-jose/go-jose/security/advisories/GHSA-p9j4-2j95-j4rv
