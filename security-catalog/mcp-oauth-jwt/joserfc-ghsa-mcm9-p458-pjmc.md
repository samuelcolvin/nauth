---
id: GHSA-mcm9-p458-pjmc
project: joserfc
category: mcp-oauth-jwt
published: 2026-11-03
severity: low
cvss: 3.1
affected: joserfc >= 1.7.3, <= 1.7.5
fixed: joserfc 1.7.6
class: JWT claim validation bypass
relevance: medium
summary: "List-valued jti is accepted by exact-value JWT claim validation"
---

# GHSA-mcm9-p458-pjmc: List-valued jti is accepted by exact-value JWT claim validation

## What happened
The joserfc advisory "List-valued jti is accepted by exact-value JWT claim validation" was published on 2026-11-03. In joserfc 1.7.5, JWTClaimsRegistry does not enforce the RFC-defined string type for the registered JWT jti claim. As a result, a configured exact-value check such as: also accepts an array-valued claim containing the expected value: Affected: joserfc >= 1.7.3, <= 1.7.5. Fixed: joserfc 1.7.6.

## Relevance to nauth
src/gateway/login.rs google_verified() relies on `jwt::verify` in src/jwt.rs (audience, both Google issuer spellings, exp with 60 seconds of leeway, nbf, and a string sub) and checks the nonce with crypto::eq. nauth no longer depends on jsonwebtoken: `jwt::verify` (src/jwt.rs) reads each claim it checks with its type, so a wrongly typed claim fails the check instead of being read as absent.

## References
- https://github.com/advisories/GHSA-mcm9-p458-pjmc
- https://github.com/authlib/joserfc/security/advisories/GHSA-mcm9-p458-pjmc
