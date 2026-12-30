---
id: GHSA-8c5h-wx78-2cfg
project: Better Auth
category: js-web
published: 2026-08-11
severity: high
cvss: 8.1 (CVSS v3)
affected: "@better-auth/sso >= 1.4.8-beta.1, < 1.4.8; @better-auth/sso >= 1.4.9, <= 1.6.26; @better-auth/sso >= 1.7.0-beta.0, <= 1.7.0-rc.4"
fixed: "@better-auth/sso 1.4.8; @better-auth/sso 1.6.27; @better-auth/sso 1.7.0-rc.5"
class: authentication / authorization logic
relevance: high
summary: "@better-auth/sso: Unproven domain claims can allow account takeover or organization joins"
---

# GHSA-8c5h-wx78-2cfg: @better-auth/sso: Unproven domain claims can allow account takeover or organization joins

## What happened
The SSO plugin trusts a provider for the email domains it claims. Two flaws let a provider owner gain that trust for a domain they do not control. With verification off, organization assignment trusts unverified domains; with it on, a provider update during a verification check can mark an unproven domain as verified.

## Relevance to nauth
This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-8c5h-wx78-2cfg
- https://github.com/advisories/GHSA-8c5h-wx78-2cfg
