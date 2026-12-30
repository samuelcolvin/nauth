---
id: GHSA-48c2-w96j-mv3m
project: Better Auth
category: js-web
published: 2026-11-03
severity: medium
cvss: 6.8 (CVSS v3)
affected: "@better-auth/kysely-adapter >= 1.5.0-beta.9, < 1.7.16; @better-auth/kysely-adapter >= 1.8.0-beta.0, < 1.8.0-beta.5; @better-auth/drizzle-adapter >= 1.5.0-beta.9, < 1.7.16; @better-auth/drizzle-adapter >= 1.8.0-beta.0, < 1.8.0-beta.5; better-auth < 1.7.16; better-auth >= 1.8.0-beta.0, < 1.8.0-beta.5"
fixed: "@better-auth/kysely-adapter 1.7.16; @better-auth/kysely-adapter 1.8.0-beta.5; @better-auth/drizzle-adapter 1.7.16; @better-auth/drizzle-adapter 1.8.0-beta.5; better-auth 1.7.16; better-auth 1.8.0-beta.5"
class: information disclosure
relevance: low
summary: "@better-auth/kysely-adapter: MySQL serial IDs can return another request's record"
---

# GHSA-48c2-w96j-mv3m: @better-auth/kysely-adapter: MySQL serial IDs can return another request's record

## What happened
After inserting a row, the adapter read the new ID back with a separate query. On a connection pool, that query could run on a different connection and return the ID of a row inserted by another request.

## Relevance to nauth
This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-48c2-w96j-mv3m
- https://github.com/advisories/GHSA-48c2-w96j-mv3m
