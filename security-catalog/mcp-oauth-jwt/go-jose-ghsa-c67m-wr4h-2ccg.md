---
id: GHSA-c67m-wr4h-2ccg
project: go-jose
category: mcp-oauth-jwt
published: 2026-10-30
severity: medium
cvss: unknown
affected: github.com/go-jose/go-jose/v4 <= v4.1.6; github.com/go-jose/go-jose/v3 all
fixed: github.com/go-jose/go-jose/v4 v4.1.7
class: JWE / JOSE cryptography
relevance: low
summary: "Denial of service processing JWS and JWE JSON serialization"
---

# GHSA-c67m-wr4h-2ccg: Denial of service processing JWS and JWE JSON serialization

## What happened
The go-jose advisory "Denial of service processing JWS and JWE JSON serialization" was published on 2026-10-30. Applications that process JWS and JWE JSON serialization from untrusted inputs can be caused to consume CPU time quadratic in input size. An attacker can craft a JWS or JWE JSON serialization object with a large number of signatures or recipients, respectively, and either a large payload or a large number of headers. This will result in the application spending time quadratic in CPU. Affected: github.com/go-jose/go-jose/v4 <= v4.1.6; github.com/go-jose/go-jose/v3 all. Fixed: github.com/go-jose/go-jose/v4 v4.1.7.

## Relevance to nauth
nauth uses no JWE. It seals its own state with AEAD from aws-lc-rs in src/crypto.rs; the relevant check is that a failed tag check always rejects, which the truncation test in src/crypto.rs covers.

## References
- https://github.com/advisories/GHSA-c67m-wr4h-2ccg
- https://github.com/go-jose/go-jose/security/advisories/GHSA-c67m-wr4h-2ccg
