---
id: GHSA-q747-mqgr-4gh7
project: Better Auth
category: js-web
published: 2026-11-03
severity: high
cvss: 8.1 (CVSS v3)
affected: better-auth >= 0.4.12-beta.7, < 1.7.16; better-auth >= 1.8.0-beta.0, < 1.8.0-beta.5
fixed: better-auth 1.7.16; better-auth 1.8.0-beta.5
class: authentication / authorization logic
relevance: high
summary: "better-auth: Phone numbers can be claimed before they are verified"
---

# GHSA-q747-mqgr-4gh7: better-auth: Phone numbers can be claimed before they are verified

## What happened
Unverified numbers. Sign-up and other flows could save a phone number on an account before anyone proved they own it. Phone sign-in then picked whichever account held the number. A one-time code (OTP) proves who controls the phone, not who owns that account.

## Relevance to nauth
This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-q747-mqgr-4gh7
- https://github.com/advisories/GHSA-q747-mqgr-4gh7
