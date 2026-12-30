---
id: GHSA-63ch-w8pw-4mf2
project: samlify
category: mcp-oauth-jwt
published: 2026-10-20
severity: medium
cvss: 6.5
affected: samlify < 2.15.0
fixed: samlify 2.15.0
class: SAML / XML signature validation
relevance: low
summary: "Signature wrapping bypass for LogoutRequest and AuthnRequest"
---

# GHSA-63ch-w8pw-4mf2: Signature wrapping bypass for LogoutRequest and AuthnRequest

## What happened
The samlify advisory "Signature wrapping bypass for LogoutRequest and AuthnRequest" was published on 2026-10-20. SAML supports signed <LogoutRequest> and <AuthnRequest> messages that the receiver validates before acting on them. In samlify 2.13.1 this validation can be bypassed: an attacker wraps a single captured, legitimately signed <Assertion> inside a forged <LogoutRequest>, or similar for an <AuthnRequest>. parseLogoutRequest and parseLoginRequest requires a signature when wantLogoutRequestSigned and isWantAuthnRequestsSigned is set: Affected: samlify < 2.15.0. Fixed: samlify 2.15.0.

## Relevance to nauth
nauth has no SAML or XML-signature code. The lesson that carries over is binding every signed sign-in message to the expected issuer, audience and request, which src/gateway/login.rs does for Google ID tokens with the issuer and audience checks of `jwt::verify` (src/jwt.rs) and the nonce check.

## References
- https://github.com/advisories/GHSA-63ch-w8pw-4mf2
- https://github.com/tngan/samlify/security/advisories/GHSA-63ch-w8pw-4mf2
