---
id: GHSA-5739-39v2-5754
project: web-token JWT Framework (PHP)
category: mcp-oauth-jwt
published: 2026-06-18
severity: medium
cvss: 6.3
affected: web-token/jwt-library < 3.4.10; web-token/jwt-library >= 4.0.0, < 4.0.7; web-token/jwt-library >= 4.1.0, < 4.1.7
fixed: web-token/jwt-library 3.4.10; web-token/jwt-library 4.0.7; web-token/jwt-library 4.1.7
class: JWE / JOSE cryptography
relevance: low
summary: "PHP JWT Library: RSA1_5 (RSAES-PKCS1-v1_5) decryption lacks implicit rejection, exposing a Bleichenbacher/Marvin padding oracle"
---

# GHSA-5739-39v2-5754: PHP JWT Library: RSA1_5 (RSAES-PKCS1-v1_5) decryption lacks implicit rejection, exposing a Bleichenbacher/Marvin padding oracle

## What happened
The web-token JWT Framework (PHP) advisory "PHP JWT Library: RSA1_5 (RSAES-PKCS1-v1_5) decryption lacks implicit rejection, exposing a Bleichenbacher/Marvin padding oracle" was published on 2026-06-18. RSACrypt::decryptWithRSA15() (used by the RSA1_5 key-encryption algorithm) implements RSAES-PKCS1-v1_5 decryption by inspecting the padding after RSADP and throwing InvalidArgumentException as soon as the padding is malformed. It does not implement the implicit-rejection countermeasure required by RFC 3447 §7.2.2 / RFC 8017 §7.1.2 (return a deterministic pseudo-random value of the expected length on padding failure and let the downstream step fail uniformly). Affected: web-token/jwt-library < 3.4.10; web-token/jwt-library >= 4.0.0, < 4.0.7; web-token/jwt-library >= 4.1.0, < 4.1.7. Fixed: web-token/jwt-library 3.4.10; web-token/jwt-library 4.0.7; web-token/jwt-library 4.1.7.

## Relevance to nauth
nauth uses no JWE. It seals its own state with AEAD from aws-lc-rs in src/crypto.rs; the relevant check is that a failed tag check always rejects, which the truncation test in src/crypto.rs covers.

## References
- https://github.com/advisories/GHSA-5739-39v2-5754
- https://github.com/web-token/jwt-framework/security/advisories/GHSA-5739-39v2-5754
- https://github.com/FriendsOfPHP/security-advisories/blob/master/web-token/jwt-library/GHSA-5739-39v2-5754.yaml
