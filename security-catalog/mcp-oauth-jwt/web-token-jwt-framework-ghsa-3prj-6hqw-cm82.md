---
id: GHSA-3prj-6hqw-cm82
project: web-token JWT Framework (PHP)
category: mcp-oauth-jwt
published: 2026-06-18
severity: high
cvss: 8.7
affected: web-token/jwt-library < 3.4.10; web-token/jwt-library >= 4.0.0, < 4.0.7; web-token/jwt-library >= 4.1.0, < 4.1.7; web-token/jwt-framework < 3.4.10; web-token/jwt-framework >= 4.0.0, < 4.0.7; web-token/jwt-framework >= 4.1.0, < 4.1.7
fixed: web-token/jwt-library 3.4.10; web-token/jwt-library 4.0.7; web-token/jwt-library 4.1.7; web-token/jwt-framework 3.4.10; web-token/jwt-framework 4.0.7; web-token/jwt-framework 4.1.7
class: JWE / JOSE cryptography
relevance: low
summary: "PHP JWT Library: PBES2-HS*+A*KW unwrap accepts an unbounded p2c iteration count, enabling CPU-amplification denial of service"
---

# GHSA-3prj-6hqw-cm82: PHP JWT Library: PBES2-HS*+A*KW unwrap accepts an unbounded p2c iteration count, enabling CPU-amplification denial of service

## What happened
The web-token JWT Framework (PHP) advisory "PHP JWT Library: PBES2-HS*+A*KW unwrap accepts an unbounded p2c iteration count, enabling CPU-amplification denial of service" was published on 2026-06-18. When a JWE uses a password-based key-encryption algorithm (PBES2-HS256+A128KW, PBES2-HS384+A192KW, PBES2-HS512+A256KW), PBES2AESKW::unwrapKey() reads the p2c (PBKDF2 iteration count) parameter directly from the attacker-controlled JOSE header and passes it to hash_pbkdf2() with no upper bound. The only validation performed (checkHeaderAdditionalParameters()) was is_int($p2c) && $p2c > 0. Affected: web-token/jwt-library < 3.4.10; web-token/jwt-library >= 4.0.0, < 4.0.7; web-token/jwt-library >= 4.1.0, < 4.1.7; web-token/jwt-framework < 3.4.10; web-token/jwt-framework >= 4.0.0, < 4.0.7; web-token/jwt-framework >= 4.1.0, < 4.1.7. Fixed: web-token/jwt-library 3.4.10; web-token/jwt-library 4.0.7; web-token/jwt-library 4.1.7; web-token/jwt-framework 3.4.10; web-token/jwt-framework 4.0.7; web-token/jwt-framework 4.1.7.

## Relevance to nauth
nauth uses no JWE. It seals its own state with AEAD from aws-lc-rs in src/crypto.rs; the relevant check is that a failed tag check always rejects, which the truncation test in src/crypto.rs covers.

## References
- https://github.com/advisories/GHSA-3prj-6hqw-cm82
- https://github.com/web-token/jwt-framework/security/advisories/GHSA-3prj-6hqw-cm82
- https://github.com/FriendsOfPHP/security-advisories/blob/master/web-token/jwt-library/GHSA-3prj-6hqw-cm82.yaml
- https://github.com/web-token/jwt-framework/releases/tag/3.4.10
- https://github.com/web-token/jwt-framework/releases/tag/4.0.7
- https://github.com/web-token/jwt-framework/releases/tag/4.1.7
