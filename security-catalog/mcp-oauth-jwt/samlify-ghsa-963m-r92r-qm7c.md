---
id: GHSA-963m-r92r-qm7c
project: samlify
category: mcp-oauth-jwt
published: 2026-10-20
severity: high
cvss: 8.2
affected: samlify < 2.15.0
fixed: samlify 2.15.0
class: SAML / XML signature validation
relevance: low
summary: "XML comment node-splitting in SP assertion extraction allows SAML impersonation and privilege escalation"
---

# GHSA-963m-r92r-qm7c: XML comment node-splitting in SP assertion extraction allows SAML impersonation and privilege escalation

## What happened
The samlify advisory "XML comment node-splitting in SP assertion extraction allows SAML impersonation and privilege escalation" was published on 2026-10-20. samlify's Service-Provider assertion extraction is vulnerable to XML-comment node-splitting. When an IdP-signed SAML message contains an XML comment inside a text value (for example a NameID or a saml:AttributeValue), the SP consumes a different value than the one the IdP actually signed. This yields account impersonation via NameID and authorization escalation via AttributeValue. It affects the HTTP-Redirect, POST-SimpleSign, and encrypted-then-signed HTTP-POST paths. Plain HTTP-POST is not affected. Affected: samlify < 2.15.0. Fixed: samlify 2.15.0.

## Relevance to nauth
nauth has no SAML or XML-signature code. The lesson that carries over is binding every signed sign-in message to the expected issuer, audience and request, which src/gateway/login.rs does for Google ID tokens with the issuer and audience checks of `jwt::verify` (src/jwt.rs) and the nonce check.

## References
- https://github.com/advisories/GHSA-963m-r92r-qm7c
- https://github.com/tngan/samlify/security/advisories/GHSA-963m-r92r-qm7c
