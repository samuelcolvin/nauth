---
id: GHSA-3gg4-m4mq-vcxc
project: samlify
category: mcp-oauth-jwt
published: 2026-10-20
severity: medium
cvss: 6.5
affected: samlify < 2.15.0
fixed: samlify 2.15.0
class: SAML / XML signature validation
relevance: low
summary: "EncryptedAssertion decryption accepts RSA-1.5 key transport and TripleDES-CBC"
---

# GHSA-3gg4-m4mq-vcxc: EncryptedAssertion decryption accepts RSA-1.5 key transport and TripleDES-CBC

## What happened
The samlify advisory "EncryptedAssertion decryption accepts RSA-1.5 key transport and TripleDES-CBC" was published on 2026-10-20. libsaml.ts::decryptAssertion() calls xmlenc.decrypt() without setting disallowDecryptionWithInsecureAlgorithm. The @authenio/xml-encryption library provides this flag to block legacy algorithms, but samlify never passes it. Key-transport and data-encryption algorithms are read from attacker-controlled <EncryptionMethod Algorithm="..."> XML elements. An SP configured with keyEncryptionAlgorithm: RSA_OAEP_MGF1P (the default) will accept an EncryptedAssertion wrapped with RSA-PKCS1-v1.5 — the precondition for Bleichenbacher-style padding oracle attacks. Affected: samlify < 2.15.0. Fixed: samlify 2.15.0.

## Relevance to nauth
nauth has no SAML or XML-signature code. The lesson that carries over is binding every signed sign-in message to the expected issuer, audience and request, which src/gateway/login.rs does for Google ID tokens with the issuer and audience checks of `jwt::verify` (src/jwt.rs) and the nonce check.

## References
- https://github.com/advisories/GHSA-3gg4-m4mq-vcxc
- https://github.com/tngan/samlify/security/advisories/GHSA-3gg4-m4mq-vcxc
