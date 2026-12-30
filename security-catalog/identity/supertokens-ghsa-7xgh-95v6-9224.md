---
id: GHSA-7xgh-95v6-9224
project: SuperTokens
category: identity
published: 2026-10-22
severity: high
cvss: 7.3
affected: ">= 24.0.0, < 24.0.4; >= 23.0.0, < 23.1.1; >= 22.0.0, < 22.1.2"
fixed: 24.0.4, 23.1.1, 22.1.2
class: account takeover
relevance: low
summary: "supertokens-node: WebAuthn account recovery accepted options generated for another email and kept passkeys an attacker registered before the email was proven"
---

# GHSA-7xgh-95v6-9224: WebAuthn account recovery accepts options generated for another email, skips the sign-up check and keeps passkeys registered before the email was proven

## What happened

The WebAuthn account recovery endpoint in supertokens-node registered the new credential using whatever generated-options id the request carried, without checking that the options were made for the email the recovery token went to. It also kept existing passkeys and sessions of a user whose email had never been verified, skipped the sign-up allowed (account linking) check, and marked the email verified. Since WebAuthn sign-up does not prove email ownership, an attacker who pre-registered with a victim's email kept access after the victim recovered the account.

## Relevance to nauth

nauth has no WebAuthn, no account recovery and no email sending. The underlying lesson (never let an unverified email claim an account) is covered by admit() in src/gateway/login.rs, which refuses unless the provider says the email is verified.

## References

- https://github.com/supertokens/supertokens-node/security/advisories/GHSA-7xgh-95v6-9224
