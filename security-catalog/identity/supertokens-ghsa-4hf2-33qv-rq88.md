---
id: GHSA-4hf2-33qv-rq88
project: SuperTokens
category: identity
published: 2026-10-22
severity: high
cvss: 7.3
affected: ">= 0.31.0, < 0.31.4; >= 0.30.0, < 0.30.4; >= 0.25.0, < 0.29.3"
fixed: 0.31.4, 0.30.4, 0.29.3
class: account takeover
relevance: medium
summary: "supertokens-python: automatic account linking checked that the incoming email was verified but not that the existing primary user's matching email was"
---

# GHSA-4hf2-33qv-rq88: Automatic account linking ignores whether the primary user's matching email is verified

## What happened

When supertokens-python required verification for automatic account linking, the email branch only checked that a primary user's login method had the same email, not that it was verified, unlike the phone branch. A primary account holding an unverified copy of an email could therefore absorb an incoming identity whose provider verified that email, joining the verified login to an account possibly created by an attacker.

## Relevance to nauth

nauth matches a signing-in person to an existing user by email in admit() (src/gateway/login.rs) and only proceeds when the provider reports the email verified. Users are created only from verified provider emails, by a sign-in that `signup.mode` admits or by `nauth users add`; an admin-created user with a mistyped or unowned email would be claimed by whoever verifies that email at Google or GitHub, which is by design but worth stating.

## References

- https://github.com/supertokens/supertokens-python/security/advisories/GHSA-4hf2-33qv-rq88
