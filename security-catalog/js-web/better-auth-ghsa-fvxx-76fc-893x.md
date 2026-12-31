---
id: CVE-2026-134321, GHSA-fvxx-76fc-893x
project: Better Auth
category: js-web
published: 2026-11-03
severity: medium
cvss: 4.2 (CVSS v3)
affected: better-auth >= 0.8.1-beta.5, < 1.7.16; better-auth >= 1.8.0-beta.0, < 1.8.0-beta.5; @better-auth/passkey >= 1.6.25, < 1.7.16; @better-auth/passkey >= 1.8.0-beta.0, < 1.8.0-beta.5
fixed: better-auth 1.7.16; better-auth 1.8.0-beta.5; @better-auth/passkey 1.7.16; @better-auth/passkey 1.8.0-beta.5
class: authentication / authorization logic
relevance: high
summary: "better-auth: Revoked sessions can stay valid with secondary storage or the cookie cache"
---

# GHSA-fvxx-76fc-893x: better-auth: Revoked sessions can stay valid with secondary storage or the cookie cache

## What happened
Bulk revocation. With secondary storage, two session changes at the same time could drop a session from the user's session list. Revoking all sessions or banning the user then missed it. Cached sessions.

## Relevance to nauth
This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-fvxx-76fc-893x
- https://github.com/advisories/GHSA-fvxx-76fc-893x
- https://nvd.nist.gov/vuln/detail/CVE-2026-134321
