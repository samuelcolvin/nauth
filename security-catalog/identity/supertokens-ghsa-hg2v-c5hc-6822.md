---
id: GHSA-hg2v-c5hc-6822
project: SuperTokens
category: identity
published: 2026-11-09
severity: medium
cvss: 6.8
affected: ">= 10.1.0, < 11.0.0; >= 11.0.0, < 11.0.10; >= 11.1.0, < 11.1.5; >= 11.2.0, < 11.2.5; >= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 11.0.10, 11.1.5, 11.2.5, 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: auth bypass
relevance: low
summary: "SuperTokens Core WebAuthn stored client-supplied credential ids, resolved the signed-in user separately from the verifying key, and leaked user ids in options"
---

# GHSA-hg2v-c5hc-6822: WebAuthn: credential ids not bound to the attestation, sign-in user resolved separately from the verifying key, and the user id leaked in register options

## What happened

SuperTokens Core's WebAuthn registration stored the credential id from the client's JSON rather than from the verified attestation, so one id could be stored for different users under different relying party ids. Sign-in verified with one credential row and then looked the user up again by credential id alone, so the key and the signed-in user could belong to different accounts. Unauthenticated register-options responses also exposed the internal user id of an existing account with the requested email.

## Relevance to nauth

nauth has no WebAuthn. The broader rule, that identity must come from the exact record that was verified, holds in src/gateway/auth.rs check(): the record loaded by key id is the one whose HMAC is verified and whose user_id is used.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-hg2v-c5hc-6822
