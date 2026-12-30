---
id: GHSA-4wq4-2ppv-q3hg
project: Better Auth
category: js-web
published: 2026-11-03
severity: critical
cvss: 9.1 (CVSS v3)
affected: "@better-auth/expo >= 1.4.0-beta.6, < 1.7.16; @better-auth/expo >= 1.8.0-beta.0, < 1.8.0-beta.5; better-auth < 1.7.16; better-auth >= 1.8.0-beta.0, < 1.8.0-beta.5"
fixed: "@better-auth/expo 1.7.16; @better-auth/expo 1.8.0-beta.5; better-auth 1.7.16; better-auth 1.8.0-beta.5"
class: open redirect
relevance: high
summary: "@better-auth/expo: Authorization proxy can sign values it did not issue"
---

# GHSA-4wq4-2ppv-q3hg: @better-auth/expo: Authorization proxy can sign values it did not issue

## What happened
Signing values it did not issue. The expo() plugin adds a public endpoint that helps the system browser start a social sign-in. The endpoint signed a value taken from the request with the application secret and returned the signature in a cookie. Better Auth uses the same secret for email verification links and, when enabled, the session cookie cache.

## Relevance to nauth
nauth has the same concern in its own post-sign-in redirect, which `safe_next` in src/gateway/login.rs limits to local paths (tested against protocol-relative and backslash forms); for the app itself, nauth neither causes nor prevents this bug. This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-4wq4-2ppv-q3hg
- https://github.com/advisories/GHSA-4wq4-2ppv-q3hg
