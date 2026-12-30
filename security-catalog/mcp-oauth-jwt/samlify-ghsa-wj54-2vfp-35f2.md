---
id: GHSA-wj54-2vfp-35f2
project: samlify
category: mcp-oauth-jwt
published: 2026-10-20
severity: high
cvss: 8.2
affected: samlify < 2.15.0
fixed: samlify 2.15.0
class: SAML / XML signature validation
relevance: low
summary: "Missing InResponseTo validation enables SAMLResponse replay and IdP-initiated SSO bypass"
---

# GHSA-wj54-2vfp-35f2: Missing InResponseTo validation enables SAMLResponse replay and IdP-initiated SSO bypass

## What happened
The samlify advisory "Missing InResponseTo validation enables SAMLResponse replay and IdP-initiated SSO bypass" was published on 2026-10-20. samlify extracts InResponseTo from <Response> but never validates it against an outstanding AuthnRequest ID cache. createLoginRequest() does not store issued request IDs anywhere. Consequences: 1. A captured SAMLResponse can be replayed any number of times within the NotOnOrAfter window. 2. A response with an attacker-invented InResponseTo value is accepted — SP has no request cache to check against. 3. A response with InResponseTo="" (empty) is accepted, enabling IdP-initiated SSO regardless of SP policy. Affected: samlify < 2.15.0. Fixed: samlify 2.15.0.

## Relevance to nauth
nauth has no SAML or XML-signature code. The lesson that carries over is binding every signed sign-in message to the expected issuer, audience and request, which src/gateway/login.rs does for Google ID tokens with the issuer and audience checks of `jwt::verify` (src/jwt.rs) and the nonce check.

## References
- https://github.com/advisories/GHSA-wj54-2vfp-35f2
- https://github.com/tngan/samlify/security/advisories/GHSA-wj54-2vfp-35f2
