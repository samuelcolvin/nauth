---
id: GHSA-4q5j-g87v-jg3j
project: SuperTokens
category: identity
published: 2026-10-22
severity: high
cvss: 7.3
affected: ">= 0.31.0, < 0.31.4; >= 0.30.0, < 0.30.4"
fixed: 0.31.4, 0.30.4
class: account takeover
relevance: low
summary: "supertokens-python: WebAuthn account recovery accepted options generated for another email and kept passkeys an attacker registered before the email was proven"
---

# GHSA-4q5j-g87v-jg3j: WebAuthn account recovery accepts options generated for another email, skips the sign-up check and keeps passkeys registered before the email was proven

## What happened

The WebAuthn account recovery endpoint in supertokens-python registered the new credential using whatever generated-options id the request carried, without checking that the options were made for the email the recovery token went to. It also kept existing passkeys and sessions of a user whose email had never been verified, skipped the sign-up allowed (account linking) check, and marked the email verified. Since WebAuthn sign-up does not prove email ownership, an attacker who pre-registered with a victim's email kept access after the victim recovered the account.

## Relevance to nauth

nauth has no WebAuthn, no account recovery and no email sending. The underlying lesson (never let an unverified email claim an account) is covered by admit() in src/gateway/login.rs, which refuses unless the provider says the email is verified.

## References

- https://github.com/supertokens/supertokens-python/security/advisories/GHSA-4q5j-g87v-jg3j
