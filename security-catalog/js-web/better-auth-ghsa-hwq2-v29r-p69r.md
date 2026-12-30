---
id: GHSA-hwq2-v29r-p69r
project: Better Auth
category: js-web
published: 2026-11-03
severity: medium
cvss: 6.4 (CVSS v3)
affected: better-auth >= 1.4.0, < 1.7.16; better-auth >= 1.8.0-beta.0, < 1.8.0-beta.5
fixed: better-auth 1.7.16; better-auth 1.8.0-beta.5
class: DoS
relevance: high
summary: "better-auth: Email-change links stay valid after the address changes hands"
---

# GHSA-hwq2-v29r-p69r: better-auth: Email-change links stay valid after the address changes hands

## What happened
An email change link recorded the old and new addresses, but not the user who asked for the change. If someone else registered the old address while the link was still valid, opening the link acted on that person's account.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it. This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-hwq2-v29r-p69r
- https://github.com/advisories/GHSA-hwq2-v29r-p69r
