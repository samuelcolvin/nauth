---
id: GHSA-c85h-5mrr-mgx4
project: Better Auth
category: js-web
published: 2026-11-03
severity: medium
cvss: 4.9 (CVSS v3)
affected: better-auth >= 1.5.5, < 1.7.16; better-auth >= 1.8.0-beta.0, < 1.8.0-beta.5
fixed: better-auth 1.7.16; better-auth 1.8.0-beta.5
class: authentication / authorization logic
relevance: medium
summary: "better-auth: Organization admins can invite an owner with a padded role name"
---

# GHSA-c85h-5mrr-mgx4: better-auth: Organization admins can invite an owner with a padded role name

## What happened
The organization plugin stops members who are not owners from inviting someone as an owner. A role value with extra whitespace passed this check, so an admin could invite an account they control as an owner.

## Relevance to nauth
This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-c85h-5mrr-mgx4
- https://github.com/advisories/GHSA-c85h-5mrr-mgx4
