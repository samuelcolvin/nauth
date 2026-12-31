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
nauth no longer finds a user by an email address. `user_id::user_id` makes the id from the provider and its permanent id of the account, Google's `sub` or GitHub's numeric id, and `login::admit` reads the user with that id, so no sign-in joins an account that another one made. `admit` still refuses an address that the provider does not report as verified, before it looks for a user: Google's `email_verified` in the signed ID token, or the `verified` flag of GitHub's primary address. No command adds a user, and an invitation is for no address. Checked at commit 17f928b, by reading the code and with its tests.

## References

- https://github.com/supertokens/supertokens-node/security/advisories/GHSA-93m2-695m-88qg
