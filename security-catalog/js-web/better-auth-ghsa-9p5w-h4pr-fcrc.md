---
id: GHSA-9p5w-h4pr-fcrc
project: Better Auth
category: js-web
published: 2026-11-03
severity: high
cvss: 8.1 (CVSS v3)
affected: "@better-auth/electron >= 1.5.0-beta.12, < 1.7.16; @better-auth/electron >= 1.8.0-beta.0, < 1.8.0-beta.5"
fixed: "@better-auth/electron 1.7.16; @better-auth/electron 1.8.0-beta.5"
class: authentication / authorization logic
relevance: high
summary: "@better-auth/electron: Desktop sign-in can return the server secret and skip two-factor"
---

# GHSA-9p5w-h4pr-fcrc: @better-auth/electron: Desktop sign-in can return the server secret and skip two-factor

## What happened
Server secret in the sign-in response. A normal sign-in could return the server's internal auth context instead of the usual response. That context includes the auth secret and the client secrets of configured social providers. Two-factor skipped.

## Relevance to nauth
This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-9p5w-h4pr-fcrc
- https://github.com/advisories/GHSA-9p5w-h4pr-fcrc
