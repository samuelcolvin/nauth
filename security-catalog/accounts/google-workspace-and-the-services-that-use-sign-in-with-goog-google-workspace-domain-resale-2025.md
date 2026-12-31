---
id: google-workspace-domain-resale-2025
project: Google Workspace, and the services that use Sign in with Google
category: accounts
published: 2025-01-13
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: user found by a value that can change or is not of the provider
relevance: high
summary: "Whoever buys the domain of a closed company can sign in to its former employees' accounts at services that go by email and domain."
---

# google-workspace-domain-resale-2025: Whoever buys the domain of a closed company can sign in to its former employees' accounts at services that go by email and domain

## What happened
Truffle Security bought the domain of a failed startup, made its old Workspace addresses again and signed in to the former employees' accounts at other services. The services identified a person by the `email` and `hd` claims, which are the same for the new owner. The report says that services avoid `sub` because it changed in about 0.04% of sign-ins at one company; SecurityWeek reports that Google disputes this and calls `sub` the right protection.

Mechanism: A new Workspace on the same domain gives ID tokens with the same `email` and `hd`, and another `sub`.

## Relevance to nauth
`user_id::user_id` makes the id from the provider and its permanent id of the account: the `sub` of Google's ID token, or GitHub's numeric id. Nothing finds a user by an address or a username, and the same person at two providers is two users. `recheck` refuses an answer about another account. nauth gets the provider's tokens itself with its own client, and accepts none from a caller. Open for the application behind nauth: the `email` in the identity JWT can later be someone else's, so it must go by `sub`; see "An email address does not say who a person is" in `known-security-issues.md`. Checked at commit 17f928b, by reading the code and with its tests.

## References
- https://trufflesecurity.com/blog/millions-at-risk-due-to-google-s-oauth-flaw
- https://www.securityweek.com/google-oauth-flaw-leads-to-account-takeover-when-domain-ownership-changes/
