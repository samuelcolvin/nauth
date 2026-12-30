---
id: GHSA-wr2x-fh6q-q243
project: samlify
category: mcp-oauth-jwt
published: 2026-10-20
severity: high
cvss: unknown
affected: samlify < 2.15.0
fixed: samlify 2.15.0
class: SAML / XML signature validation
relevance: low
summary: "Redirect and SimpleSign signatures are not bound to the parsed message"
---

# GHSA-wr2x-fh6q-q243: Redirect and SimpleSign signatures are not bound to the parsed message

## What happened
The samlify advisory "Redirect and SimpleSign signatures are not bound to the parsed message" was published on 2026-10-20. On the HTTP-Redirect and POST-SimpleSign bindings, samlify verified the detached signature over the caller-supplied octetString, but parsed the SAML message from the query string or form fields. It never checked that the two carried the same message. Affected: samlify < 2.15.0. Fixed: samlify 2.15.0.

## Relevance to nauth
nauth has no SAML or XML-signature code. The lesson that carries over is binding every signed sign-in message to the expected issuer, audience and request, which src/gateway/login.rs does for Google ID tokens with the issuer and audience checks of `jwt::verify` (src/jwt.rs) and the nonce check.

## References
- https://github.com/advisories/GHSA-wr2x-fh6q-q243
- https://github.com/tngan/samlify/security/advisories/GHSA-wr2x-fh6q-q243
