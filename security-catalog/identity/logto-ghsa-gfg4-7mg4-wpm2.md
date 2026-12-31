---
id: GHSA-gfg4-7mg4-wpm2
project: Logto
category: identity
published: 2026-11-09
severity: critical
cvss: 9.1
affected: "@logto/connector-apple >= 1.2.0, <= 1.6.10; logto-io/logto >= 1.14.0, <= 1.45.0"
fixed: "@logto/connector-apple 1.6.11; logto-io/logto 1.46.0"
class: account takeover
relevance: high
summary: "Logto Apple connector took the email from an unsigned form field instead of the signed ID token, allowing account takeover."
---

# GHSA-gfg4-7mg4-wpm2: Apple connector trusts the unsigned user.email form field, allowing account takeover

## What happened
Apple posts back both a signed ID token and a plain `user` form field, relayed by the browser. Logto's Apple connector preferred the email in the unsigned field, so the person signing in could replace it with any address. With their own Apple ID an attacker could sign into a victim's existing account matched by email, or register first under the victim's address.

## Relevance to nauth
nauth no longer finds a user by an email address. `user_id::user_id` makes the id from the provider and its permanent id of the account, Google's `sub` or GitHub's numeric id, and `login::admit` reads the user with that id, so no sign-in joins an account that another one made. `admit` still refuses an address that the provider does not report as verified, before it looks for a user: Google's `email_verified` in the signed ID token, or the `verified` flag of GitHub's primary address. No command adds a user, and an invitation is for no address. Checked at commit 17f928b, by reading the code and with its tests.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-gfg4-7mg4-wpm2
