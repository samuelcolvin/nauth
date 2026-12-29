---
id: GHSA-hwgg-pgp5-r4ch
project: joserfc
category: mcp-oauth-jwt
published: 2026-11-03
severity: high
cvss: 7.5
affected: joserfc <= 1.7.5
fixed: joserfc 1.7.6
class: JWE / JOSE cryptography
relevance: low
summary: "JWE JSON aad segment is decoded with no size limit, bypassing every other JWERegistry cap"
---

# GHSA-hwgg-pgp5-r4ch: JWE JSON aad segment is decoded with no size limit, bypassing every other JWERegistry cap

## What happened
The joserfc advisory "JWE JSON aad segment is decoded with no size limit, bypassing every other JWERegistry cap" was published on 2026-11-03. JWERegistry caps every segment of a JWE JSON serialization except aad. extract_segments validates iv, ciphertext and tag before decoding them, extract_recipient validates encrypted_key, and aad is base64-decoded with no check at all. An attacker sends a 16-byte ciphertext and a 256MB aad, and the process allocates about 2GB before the cryptographic rejection. src/joserfc/_rfc7516/json.py, extract_segments: Affected: joserfc <= 1.7.5. Fixed: joserfc 1.7.6.

## Relevance to nauth
nauth uses no JWE. It seals its own state with AEAD from aws-lc-rs in src/crypto.rs; the relevant check is that a failed tag check always rejects, which the truncation test in src/crypto.rs covers.

## References
- https://github.com/advisories/GHSA-hwgg-pgp5-r4ch
- https://github.com/authlib/joserfc/security/advisories/GHSA-hwgg-pgp5-r4ch
