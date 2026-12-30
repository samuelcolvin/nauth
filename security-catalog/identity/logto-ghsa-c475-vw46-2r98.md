---
id: GHSA-c475-vw46-2r98
project: Logto
category: identity
published: 2026-11-09
severity: high
cvss: 7.4
affected: ">= 1.12.0, <= 1.45.0"
fixed: "1.46.0"
class: auth bypass
relevance: medium
summary: "Logto SAML SSO connector did not check the assertion audience, so an assertion signed for another service provider signed users in."
---

# GHSA-c475-vw46-2r98: logto vulnerable to SAML authentication bypass via unchecked assertion audience

## What happened
Logto's SAML enterprise SSO connector relied on samlify for signature, issuer and time checks, but samlify leaves audience, recipient, destination and InResponseTo to the caller, and Logto did not check them. An assertion the identity provider signed for a different service provider was accepted, and Logto signed in as whichever user it named.

## Relevance to nauth
nauth has no SAML, but the sign-in side has the same audience question for OIDC: the Google id_token check in src/gateway/login.rs sets audience to the configured client_id, pins RS256, checks issuer, requires exp/iss/aud/sub and compares the nonce. That matches what was missing here; keep those checks if the validation code changes.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-c475-vw46-2r98
