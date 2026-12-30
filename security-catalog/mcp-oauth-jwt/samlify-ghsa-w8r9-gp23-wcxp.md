---
id: GHSA-w8r9-gp23-wcxp
project: samlify
category: mcp-oauth-jwt
published: 2026-10-20
severity: critical
cvss: 9.1
affected: samlify < 2.15.0
fixed: samlify 2.15.0
class: SAML / XML signature validation
relevance: low
summary: "samlify accepts an attacker-controlled signing certificate when IdP metadata uses RSAKeyValue"
---

# GHSA-w8r9-gp23-wcxp: samlify accepts an attacker-controlled signing certificate when IdP metadata uses RSAKeyValue

## What happened
The samlify advisory "samlify accepts an attacker-controlled signing certificate when IdP metadata uses RSAKeyValue" was published on 2026-10-20. I found a signature trust issue in samlify 2.13.1. If the configured IdP metadata publishes its signing key as ds:RSAKeyValue instead of ds:X509Certificate, samlify does not import that key. The parsed X.509 certificate list is empty. During response verification, an empty metadata certificate list causes samlify to skip the certificate mismatch check. It then takes the X.509 certificate from the untrusted SAML response and uses it to verify the response signature. Affected: samlify < 2.15.0. Fixed: samlify 2.15.0.

## Relevance to nauth
nauth has no SAML or XML-signature code. The lesson that carries over is binding every signed sign-in message to the expected issuer, audience and request, which src/gateway/login.rs does for Google ID tokens with the issuer and audience checks of `jwt::verify` (src/jwt.rs) and the nonce check.

## References
- https://github.com/advisories/GHSA-w8r9-gp23-wcxp
- https://github.com/tngan/samlify/security/advisories/GHSA-w8r9-gp23-wcxp
