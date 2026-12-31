---
id: GHSA-6v2c-352p-ghmw
project: authentik
category: identity
published: 2026-11-25
severity: high
cvss: 8.7
affected: "<= 2026.5.8; <= 2026.8.6"
fixed: 2026.5.9, 2026.8.7
class: account takeover
relevance: medium
summary: "authentik matched JWTs from federated OIDC sources to existing users by the username claim, so a controllable username let anyone act as any user."
---

# GHSA-6v2c-352p-ghmw: Federated JWTs matched to existing users by username

## What happened
When an OAuth2 provider accepted JWTs from federated OIDC sources, authentik mapped the token to any existing user with the same username. Anyone able to get the source IdP to issue a JWT with a chosen username could impersonate that user, which also converted the account into a service account.

## Relevance to nauth
nauth no longer finds a user by an email address. `user_id::user_id` makes the id from the provider and its permanent id of the account, Google's `sub` or GitHub's numeric id, and `login::admit` reads the user with that id, so no sign-in joins an account that another one made. `admit` still refuses an address that the provider does not report as verified, before it looks for a user: Google's `email_verified` in the signed ID token, or the `verified` flag of GitHub's primary address. No command adds a user, and an invitation is for no address. Checked at commit 17f928b, by reading the code and with its tests.

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-6v2c-352p-ghmw
