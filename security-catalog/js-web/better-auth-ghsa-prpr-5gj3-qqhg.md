---
id: GHSA-prpr-5gj3-qqhg
project: Better Auth
category: js-web
published: 2026-06-26
severity: high
cvss: 8.1 (CVSS v3)
affected: "@better-auth/sso <= 1.6.20; @better-auth/sso >= 1.7.0-beta.0, < 1.7.0-beta.10"
fixed: "@better-auth/sso 1.6.21; @better-auth/sso 1.7.0-beta.10"
class: authentication / authorization logic
relevance: high
summary: "@better-auth/sso: Four SSO flaws let an attacker sign in as another user"
---

# GHSA-prpr-5gj3-qqhg: @better-auth/sso: Four SSO flaws let an attacker sign in as another user

## What happened
The SSO plugin can trust a sign-in for an identity it should not trust. Four separate flaws cause this: in domain verification, in deleting SSO providers, in SAML sign-in, and in SAML single logout. Each one lets an attacker sign in as another user, and one upgrade fixes all four.

## Relevance to nauth
This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-prpr-5gj3-qqhg
- https://github.com/advisories/GHSA-prpr-5gj3-qqhg
