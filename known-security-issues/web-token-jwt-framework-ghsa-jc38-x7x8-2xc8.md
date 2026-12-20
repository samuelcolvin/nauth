---
id: GHSA-jc38-x7x8-2xc8
project: web-token JWT Framework (PHP)
category: mcp-oauth-jwt
published: 2026-06-18
severity: high
cvss: 8.1
affected: web-token/jwt-library < 3.4.10; web-token/jwt-library >= 4.0.0, < 4.0.7; web-token/jwt-library >= 4.1.0, < 4.1.7; web-token/jwt-bundle < 3.4.10; web-token/jwt-bundle >= 4.0.0, < 4.0.7; web-token/jwt-bundle >= 4.1.0, < 4.1.7; web-token/jwt-experimental < 3.4.10; web-token/jwt-experimental >= 4.0.0, < 4.0.7; web-token/jwt-experimental >= 4.1.0, < 4.1.7; web-token/jwt-framework < 3.4.10; web-token/jwt-framework >= 4.0.0, < 4.0.7; web-token/jwt-framework >= 4.1.0, < 4.1.7
fixed: web-token/jwt-library 3.4.10; web-token/jwt-library 4.0.7; web-token/jwt-library 4.1.7; web-token/jwt-bundle 3.4.10; web-token/jwt-bundle 4.0.7; web-token/jwt-bundle 4.1.7; web-token/jwt-experimental 3.4.10; web-token/jwt-experimental 4.0.7; web-token/jwt-experimental 4.1.7; web-token/jwt-framework 3.4.10; web-token/jwt-framework 4.0.7; web-token/jwt-framework 4.1.7
class: JWT algorithm / key-type confusion
relevance: low
summary: "PHP JWT Framework: JWSVerifier uses algorithm from unprotected header, enabling algorithm confusion attacks"
---

# GHSA-jc38-x7x8-2xc8: PHP JWT Framework: JWSVerifier uses algorithm from unprotected header, enabling algorithm confusion attacks

## What happened
The web-token JWT Framework (PHP) advisory "PHP JWT Framework: JWSVerifier uses algorithm from unprotected header, enabling algorithm confusion attacks" was published on 2026-06-18. JWSVerifier::getAlgorithm() in src/Library/Signature/JWSVerifier.php (line 144) merges protected and unprotected headers using PHP's spread operator: In PHP, when spreading arrays with duplicate string keys, the last array's values take precedence. Since the unprotected header (getHeader()) is spread second, an attacker can override the integrity-protected alg parameter by placing a different value in the unprotected header. Affected: web-token/jwt-library < 3.4.10; web-token/jwt-library >= 4.0.0, < 4.0.7; web-token/jwt-library >= 4.1.0, < 4.1.7; web-token/jwt-bundle < 3.4.10; web-token/jwt-bundle >= 4.0.0, < 4.0.7; web-token/jwt-bundle >= 4.1.0, < 4.1.7; web-token/jwt-experimental < 3.4.10; web-token/jwt-experimental >= 4.0.0, < 4.0.7; web-token/jwt-experimental >= 4.1.0, < 4.1.7; web-token/jwt-framework < 3.4.10; web-token/jwt-framework >= 4.0.0, < 4.0.7; web-token/jwt-framework >= 4.1.0, < 4.1.7. Fixed: web-token/jwt-library 3.4.10; web-token/jwt-library 4.0.7; web-token/jwt-library 4.1.7; web-token/jwt-bundle 3.4.10; web-token/jwt-bundle 4.0.7; web-token/jwt-bundle 4.1.7; web-token/jwt-experimental 3.4.10; web-token/jwt-experimental 4.0.7; web-token/jwt-experimental 4.1.7; web-token/jwt-framework 3.4.10; web-token/jwt-framework 4.0.7; web-token/jwt-framework 4.1.7.

## Relevance to nauth
nauth signs only RS256 (src/identity.rs) and, when it verifies Google ID tokens, rejects any header alg other than RS256, uses Validation::new(RS256) and builds the key with DecodingKey::from_rsa_components (src/login.rs google), so no HMAC or JWK-derived key path is reachable. Keep the algorithm pinned on both checks.

## References
- https://github.com/advisories/GHSA-jc38-x7x8-2xc8
- https://github.com/web-token/jwt-framework/security/advisories/GHSA-jc38-x7x8-2xc8
- https://github.com/FriendsOfPHP/security-advisories/blob/master/web-token/jwt-library/GHSA-jc38-x7x8-2xc8.yaml
