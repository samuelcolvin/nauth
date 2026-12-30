---
id: GHSA-mx9r-x6ww-qjw9
project: Better Auth
category: js-web
published: 2026-09-29
severity: high
cvss: 8.1 (CVSS v3)
affected: "@better-auth/sso >= 1.7.0-rc.2, < 1.7.0; @better-auth/sso >= 1.7.0, < 1.7.3"
fixed: "@better-auth/sso 1.7.3; @better-auth/sso 1.7.3"
class: authentication / authorization logic
relevance: high
summary: "@better-auth/sso: Personal SSO providers can sign in as another provider's users"
---

# GHSA-mx9r-x6ww-qjw9: @better-auth/sso: Personal SSO providers can sign in as another provider's users

## What happened
The SSO plugin lets signed-in users register an OIDC or SAML provider. In affected versions, sign-in through a personal provider could match an account linked through a different provider and create a session for that account.

## Relevance to nauth
This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-mx9r-x6ww-qjw9
- https://github.com/advisories/GHSA-mx9r-x6ww-qjw9
