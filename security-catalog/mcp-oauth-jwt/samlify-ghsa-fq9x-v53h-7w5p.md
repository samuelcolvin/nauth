---
id: GHSA-fq9x-v53h-7w5p
project: samlify
category: mcp-oauth-jwt
published: 2026-10-20
severity: medium
cvss: 6.8
affected: samlify < 2.15.0
fixed: samlify 2.15.0
class: SAML / XML signature validation
relevance: low
summary: "samlify: CVE-2026-46490 fix escapes attribute values but leaves attribute metadata (name/nameFormat) unescaped"
---

# GHSA-fq9x-v53h-7w5p: samlify: CVE-2026-46490 fix escapes attribute values but leaves attribute metadata (name/nameFormat) unescaped

## What happened
The samlify advisory "samlify: CVE-2026-46490 fix escapes attribute values but leaves attribute metadata (name/nameFormat) unescaped" was published on 2026-10-20. Target: tngan/samlify (npm samlify) Status: 2.13.0 fixed the attribute-value injection (escapeTag now escapes element text), but attributeStatementBuilder still substitutes attribute metadata fields ({Name}, {NameFormat}, {ValueXsiType}, {ValueXmlnsXs}, {ValueXmlnsXsi}) raw — so XML injection into the signed assertion persists when those fields are attacker-influenced. Class: CWE-91 XML injection → privilege escalation in signed SAML. Methodology: M1 incomplete-fix audit, diff-first + executed control. Severity: Medium (precondition-gated; see below). Affected: samlify < 2.15.0. Fixed: samlify 2.15.0.

## Relevance to nauth
nauth has no SAML or XML-signature code. The lesson that carries over is binding every signed sign-in message to the expected issuer, audience and request, which src/gateway/login.rs does for Google ID tokens with the issuer and audience checks of `jwt::verify` (src/jwt.rs) and the nonce check.

## References
- https://github.com/advisories/GHSA-fq9x-v53h-7w5p
- https://github.com/tngan/samlify/security/advisories/GHSA-fq9x-v53h-7w5p
