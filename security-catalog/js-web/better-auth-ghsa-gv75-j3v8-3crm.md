---
id: GHSA-gv75-j3v8-3crm
project: Better Auth
category: js-web
published: 2026-11-03
severity: low
cvss: 3.1 (CVSS v3)
affected: "@better-auth/passkey >= 1.4.0-beta.16, < 1.7.16; @better-auth/passkey >= 1.8.0-beta.0, < 1.8.0-beta.5; better-auth >= 1.2.0-beta.18, < 1.4.0"
fixed: "@better-auth/passkey 1.7.16; @better-auth/passkey 1.8.0-beta.5; better-auth 1.4.0"
class: authentication / authorization logic
relevance: medium
summary: "@better-auth/passkey: Passkey verification does not enforce origin or user verification"
---

# GHSA-gv75-j3v8-3crm: @better-auth/passkey: Passkey verification does not enforce origin or user verification

## What happened
User verification. With userVerification: "required", the server asked the authenticator to verify the user, for example with a PIN or fingerprint, but did not confirm that it happened. The default "preferred" setting allows responses without this check by design. Origin.

## Relevance to nauth
This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-gv75-j3v8-3crm
- https://github.com/advisories/GHSA-gv75-j3v8-3crm
