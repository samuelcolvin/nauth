---
id: sign-in-with-github-username-2018
project: Applications with Sign in with GitHub
category: accounts
published: 2018-11-27
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: user found by a value that can change or is not of the provider
relevance: high
summary: "Several applications found a user by their GitHub username, which someone else can take after it is changed."
---

# sign-in-with-github-username-2018: Several applications found a user by their GitHub username, which someone else can take after it is changed

## What happened
Ory reported several applications that match a GitHub sign-in with their own user by username. GitHub lets a person change their username, and the old one can then be registered by someone else. The new holder of the name signs in to the account of the person who had it before.

Mechanism: The application stored the username and not the numeric id of the account.

## Relevance to nauth
`user_id::user_id` makes the id from the provider and its permanent id of the account: the `sub` of Google's ID token, or GitHub's numeric id. Nothing finds a user by an address or a username, and the same person at two providers is two users. `recheck` refuses an answer about another account. nauth gets the provider's tokens itself with its own client, and accepts none from a caller. Open for the application behind nauth: the `email` in the identity JWT can later be someone else's, so it must go by `sub`; see "An email address does not say who a person is" in `known-security-issues.md`. Checked at commit 17f928b, by reading the code and with its tests.

## References
- https://www.ory.com/blog/sign-in-with-user-impersonation-oauth2-openid-connect
