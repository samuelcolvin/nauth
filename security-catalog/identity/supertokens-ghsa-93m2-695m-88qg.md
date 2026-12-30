---
id: GHSA-93m2-695m-88qg
project: SuperTokens
category: identity
published: 2026-10-22
severity: high
cvss: 7.3
affected: ">= 24.0.0, < 24.0.4; >= 23.0.0, < 23.1.1; >= 16.0.0, < 22.1.2"
fixed: 24.0.4, 23.1.1, 22.1.2
class: account takeover
relevance: medium
summary: "supertokens-node: automatic account linking checked that the incoming email was verified but not that the existing primary user's matching email was"
---

# GHSA-93m2-695m-88qg: Automatic account linking ignores whether the primary user's matching email is verified

## What happened

When supertokens-node required verification for automatic account linking, the email branch only checked that a primary user's login method had the same email, not that it was verified, unlike the phone branch. A primary account holding an unverified copy of an email could therefore absorb an incoming identity whose provider verified that email, joining the verified login to an account possibly created by an attacker.

## Relevance to nauth

nauth matches a signing-in person to an existing user by email in admit() (src/gateway/login.rs) and only proceeds when the provider reports the email verified. Users are created only from verified provider emails, by a sign-in that `signup.mode` admits or by `nauth users add`; an admin-created user with a mistyped or unowned email would be claimed by whoever verifies that email at Google or GitHub, which is by design but worth stating.

## References

- https://github.com/supertokens/supertokens-node/security/advisories/GHSA-93m2-695m-88qg
