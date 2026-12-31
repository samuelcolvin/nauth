---
id: GHSA-2w87-q3mm-f3v2
project: SuperTokens
category: identity
published: 2026-11-09
severity: medium
cvss: 6.4
affected: ">= 9.0.0, < 11.0.0; >= 11.0.0, < 11.0.10; >= 11.1.0, < 11.1.5; >= 11.2.0, < 11.2.5; >= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 11.0.10, 11.1.5, 11.2.5, 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: account takeover
relevance: low
summary: "Email-password sign-up auto-verified placeholder fake emails belonging to other users, enabling takeover through automatic account linking"
---

# GHSA-2w87-q3mm-f3v2: Email-password sign-up auto-verifies another user's placeholder email, enabling account takeover through account linking

## What happened

SuperTokens Core marked any email-password sign-up address ending in its placeholder domains as verified, without checking whose placeholder it was. The SDKs generate such placeholders for users whose provider gives no email (for example from a public Twitter user id). A signed-in attacker could add a password login method with a victim's placeholder, have it auto-verified, and use automatic account linking to take over the victim's future account.

## Relevance to nauth
nauth no longer finds a user by an email address. `user_id::user_id` makes the id from the provider and its permanent id of the account, Google's `sub` or GitHub's numeric id, and `login::admit` reads the user with that id, so no sign-in joins an account that another one made. `admit` still refuses an address that the provider does not report as verified, before it looks for a user: Google's `email_verified` in the signed ID token, or the `verified` flag of GitHub's primary address. No command adds a user, and an invitation is for no address. Checked at commit 17f928b, by reading the code and with its tests.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-2w87-q3mm-f3v2
