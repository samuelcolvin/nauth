---
id: fusionauth-1-70-0-security-fixes
project: fusionauth
category: identity
published: 2026-10-28
severity: unknown
cvss: unknown
affected: "< 1.70.0"
fixed: "1.70.0"
class: multiple
relevance: low
summary: "FusionAuth 1.70.0 fixed a large number of unspecified security issues in SAML, tenant isolation, MFA, identity provider login and linking, and HTTP handling."
---

# fusionauth-1-70-0-security-fixes: Multiple fixes in SAML, tenant isolation, MFA, identity provider login and request handling

## What happened
The 1.70.0 release notes say it fixes a large number of security issues and recommend updating as soon as possible. They list them only by area: SAML v2 response handling, tenant isolation for tenant-scoped API keys and the Tenant Manager, MFA and passkey enrollment, identity provider login and linking, Prime MVC and java-http request handling, and theme and Admin UI rendering. No individual details are published.

## Relevance to nauth
nauth no longer finds a user by an email address. `user_id::user_id` makes the id from the provider and its permanent id of the account, Google's `sub` or GitHub's numeric id, and `login::admit` reads the user with that id, so no sign-in joins an account that another one made. `admit` still refuses an address that the provider does not report as verified, before it looks for a user: Google's `email_verified` in the signed ID token, or the `verified` flag of GitHub's primary address. No command adds a user, and an invitation is for no address. Checked at commit 17f928b, by reading the code and with its tests.

## References
- https://fusionauth.io/docs/release-notes
