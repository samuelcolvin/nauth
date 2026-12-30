---
id: GHSA-vvgp-wfq3-pjxj
project: joserfc
category: mcp-oauth-jwt
published: 2026-11-03
severity: high
cvss: 7.4
affected: joserfc =1.7.5
fixed: joserfc 1.7.7
class: JWT algorithm / key-type confusion
relevance: low
summary: "joserfc OctKey accepts DER-encoded RSA public keys as HMAC secrets (key-type confusion enables HS256 forgery)"
---

# GHSA-vvgp-wfq3-pjxj: joserfc OctKey accepts DER-encoded RSA public keys as HMAC secrets (key-type confusion enables HS256 forgery)

## What happened
The joserfc advisory "joserfc OctKey accepts DER-encoded RSA public keys as HMAC secrets (key-type confusion enables HS256 forgery)" was published on 2026-11-03. OctBinding.import_from_bytes in joserfc/_rfc7518/oct_key.py accepts raw DER-encoded RSA public key bytes as HMAC ("oct") key material, with zero warnings. An attacker who holds the service's public key can import it as an oct key and forge HS256 tokens for any subject, which the service then verifies successfully. This is a key-type/algorithm confusion flaw in the same family as the python-jose DER bypass (CVE-2026-85394) and the previously reported authlib empty-HMAC-key issue (GHSA-8m4g-j4wp-wgcg). Affected: joserfc =1.7.5. Fixed: joserfc 1.7.7.

## Relevance to nauth
nauth signs only RS256 (src/gateway/identity.rs) and, when it verifies Google ID tokens, `jwt::verify` (src/jwt.rs) rejects any header alg other than RS256 and verifies with the RSA modulus and exponent of the JWK through aws-lc-rs, so no HMAC or JWK-derived key path is reachable. Keep the algorithm pinned on both checks.

## References
- https://github.com/advisories/GHSA-vvgp-wfq3-pjxj
- https://github.com/authlib/joserfc/security/advisories/GHSA-vvgp-wfq3-pjxj
