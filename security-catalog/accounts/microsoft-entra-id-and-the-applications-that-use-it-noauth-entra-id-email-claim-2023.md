---
id: noauth-entra-id-email-claim-2023
project: Microsoft Entra ID, and the applications that use it
category: accounts
published: 2023-06-20
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: user found by a value that can change or is not of the provider
relevance: high
summary: "Applications that found a user by the email claim of Entra ID let the admin of any tenant sign in as anyone."
---

# noauth-entra-id-email-claim-2023: Applications that found a user by the email claim of Entra ID let the admin of any tenant sign in as anyone

## What happened
Descope published that the `email` claim of Azure AD can be changed and is not verified. An attacker makes a tenant, sets the victim's address on a user there and signs in with Microsoft to an application that identifies users by email. In 2025 Semperis tested 104 applications and found nine of them open to it.

Mechanism: The Email attribute under "Contact Information" of a user in the attacker's tenant becomes the `email` claim.

## Relevance to nauth
`user_id::user_id` makes the id from the provider and its permanent id of the account: the `sub` of Google's ID token, or GitHub's numeric id. Nothing finds a user by an address or a username, and the same person at two providers is two users. `recheck` refuses an answer about another account. nauth gets the provider's tokens itself with its own client, and accepts none from a caller. Open for the application behind nauth: the `email` in the identity JWT can later be someone else's, so it must go by `sub`; see "An email address does not say who a person is" in `known-security-issues.md`. Checked at commit 17f928b, by reading the code and with its tests.

## References
- https://www.descope.com/blog/post/noauth
- https://learn.microsoft.com/en-us/entra/identity-platform/migrate-off-email-claim-authorization
- https://www.infosecurity-magazine.com/news/microsoft-noauth-flaw-2025/
