---
id: GHSA-6vvh-pxr4-25r7
project: web-token JWT Framework (PHP)
category: mcp-oauth-jwt
published: 2026-06-18
severity: medium
cvss: 6
affected: web-token/jwt-experimental <= 4.1.6; web-token/jwt-library < 3.4.10; web-token/jwt-library >= 4.0.0, < 4.0.7; web-token/jwt-library >= 4.1.0, < 4.1.7
fixed: web-token/jwt-library 3.4.10; web-token/jwt-library 4.0.7; web-token/jwt-library 4.1.7
class: JWE / JOSE cryptography
relevance: low
summary: "PHP JWT Framework: Chacha20Poly1305 key-encryption algorithm discards the Poly1305 authentication tag, performing no authentication on decryption"
---

# GHSA-6vvh-pxr4-25r7: PHP JWT Framework: Chacha20Poly1305 key-encryption algorithm discards the Poly1305 authentication tag, performing no authentication on decryption

## What happened
The web-token JWT Framework (PHP) advisory "PHP JWT Framework: Chacha20Poly1305 key-encryption algorithm discards the Poly1305 authentication tag, performing no authentication on decryption" was published on 2026-06-18. The experimental Chacha20Poly1305 key-encryption algorithm generates the 16-byte Poly1305 authentication tag during encryptKey() but discards it: the tag is never written to the header and therefore never reaches the wire. On the receiving side, decryptKey() calls openssl_decrypt('chacha20-poly1305', ...) without the tag argument, which makes OpenSSL skip authentication entirely. Affected: web-token/jwt-experimental <= 4.1.6; web-token/jwt-library < 3.4.10; web-token/jwt-library >= 4.0.0, < 4.0.7; web-token/jwt-library >= 4.1.0, < 4.1.7. Fixed: web-token/jwt-library 3.4.10; web-token/jwt-library 4.0.7; web-token/jwt-library 4.1.7.

## Relevance to nauth
nauth uses no JWE. It seals its own state with AEAD from aws-lc-rs in src/crypto.rs; the relevant check is that a failed tag check always rejects, which the truncation test in src/crypto.rs covers.

## References
- https://github.com/advisories/GHSA-6vvh-pxr4-25r7
- https://github.com/web-token/jwt-framework/security/advisories/GHSA-6vvh-pxr4-25r7
- https://github.com/FriendsOfPHP/security-advisories/blob/master/web-token/jwt-library/GHSA-6vvh-pxr4-25r7.yaml
