---
id: GHSA-wxh7-j2vx-w63f
project: samlify
category: mcp-oauth-jwt
published: 2026-10-20
severity: high
cvss: 8.2
affected: samlify < 2.15.0
fixed: samlify 2.15.0
class: SAML / XML signature validation
relevance: low
summary: "Missing AudienceRestriction enforcement enables cross-SP account takeover"
---

# GHSA-wxh7-j2vx-w63f: Missing AudienceRestriction enforcement enables cross-SP account takeover

## What happened
The samlify advisory "Missing AudienceRestriction enforcement enables cross-SP account takeover" was published on 2026-10-20. samlify's parseLoginResponse() never compares the <AudienceRestriction><Audience> value in the verified assertion to the receiving SP's entityID. SAML core §2.5.1.4 states the SP MUST reject a response whose audience does not match its entityID. extractor.ts::loginResponseFields() correctly extracts audience from the verified assertion (shortcut-scoped, so it comes from the cryptographically verified portion). Affected: samlify < 2.15.0. Fixed: samlify 2.15.0.

## Relevance to nauth
nauth has no SAML or XML-signature code. The lesson that carries over is binding every signed sign-in message to the expected issuer, audience and request, which src/gateway/login.rs does for Google ID tokens with the issuer and audience checks of `jwt::verify` (src/jwt.rs) and the nonce check.

## References
- https://github.com/advisories/GHSA-wxh7-j2vx-w63f
- https://github.com/tngan/samlify/security/advisories/GHSA-wxh7-j2vx-w63f
