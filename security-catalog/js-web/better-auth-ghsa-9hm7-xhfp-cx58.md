---
id: GHSA-9hm7-xhfp-cx58
project: Better Auth
category: js-web
published: 2026-11-03
severity: medium
cvss: 5.9 (CVSS v3)
affected: better-auth >= 0.4.9, < 1.7.16; better-auth >= 1.8.0-beta.0, < 1.8.0-beta.5
fixed: better-auth 1.7.16; better-auth 1.8.0-beta.5
class: authentication / authorization logic
relevance: high
summary: "better-auth: OAuth sign-in can treat an unverified provider email as verified"
---

# GHSA-9hm7-xhfp-cx58: better-auth: OAuth sign-in can treat an unverified provider email as verified

## What happened
String claims. Better Auth treated any non-empty email_verified value as verified, so the string "false" passed. Profile and token mismatch. With generic OAuth, the user info profile was not checked against the ID token's subject, and direct ID-token sign-in could load the profile from a submitted access token.

## Relevance to nauth
This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-9hm7-xhfp-cx58
- https://github.com/advisories/GHSA-9hm7-xhfp-cx58
