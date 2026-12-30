---
id: GHSA-g95c-wqvr-8c3j
project: Better Auth
category: js-web
published: 2026-11-03
severity: medium
cvss: 6.8 (CVSS v3)
affected: better-auth < 1.7.16; better-auth >= 1.8.0-beta.0, < 1.8.0-beta.5
fixed: better-auth 1.7.16; better-auth 1.8.0-beta.5
class: authentication / authorization logic
relevance: high
summary: "better-auth: Admin roles with user:update can change another user's phone number"
---

# GHSA-g95c-wqvr-8c3j: better-auth: Admin roles with user:update can change another user's phone number

## What happened
The admin update-user endpoint requires a separate permission to change a user's email address, but not to change their phone number. A role allowed to edit user profiles could set another user's phone number and mark it as verified.

## Relevance to nauth
This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-g95c-wqvr-8c3j
- https://github.com/advisories/GHSA-g95c-wqvr-8c3j
