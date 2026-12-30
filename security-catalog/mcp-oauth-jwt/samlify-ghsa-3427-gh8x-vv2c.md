---
id: GHSA-3427-gh8x-vv2c
project: samlify
category: mcp-oauth-jwt
published: 2026-10-20
severity: high
cvss: 7.5
affected: samlify < 2.15.0
fixed: samlify 2.15.0
class: SAML / XML signature validation
relevance: low
summary: "Unbounded DEFLATE Inflation in SAML Redirect Binding Parser Leads to Remote Unauthenticated Denial of Service"
---

# GHSA-3427-gh8x-vv2c: Unbounded DEFLATE Inflation in SAML Redirect Binding Parser Leads to Remote Unauthenticated Denial of Service

## What happened
The samlify advisory "Unbounded DEFLATE Inflation in SAML Redirect Binding Parser Leads to Remote Unauthenticated Denial of Service" was published on 2026-10-20. samlify's HTTP-Redirect binding parser decompresses attacker-controlled SAMLRequest/SAMLResponse query parameters using zlib.inflateRawSync() without any output-size limit, and does so *before* any XML well-formedness check or signature verification takes place. A small, highly compressible payload (a "decompression bomb") on the order of tens of kilobytes can be crafted to inflate to tens or hundreds of megabytes inside the Node.js process, causing significant CPU and memory (RSS) consumption. Affected: samlify < 2.15.0. Fixed: samlify 2.15.0.

## Relevance to nauth
nauth has no SAML or XML-signature code. The lesson that carries over is binding every signed sign-in message to the expected issuer, audience and request, which src/gateway/login.rs does for Google ID tokens with the issuer and audience checks of `jwt::verify` (src/jwt.rs) and the nonce check.

## References
- https://github.com/advisories/GHSA-3427-gh8x-vv2c
- https://github.com/tngan/samlify/security/advisories/GHSA-3427-gh8x-vv2c
