---
id: GHSA-2f9c-7xj7-gh55
project: Better Auth
category: js-web
published: 2026-11-03
severity: medium
cvss: 4.8 (CVSS v3)
affected: better-auth >= 1.3.7, < 1.7.16; better-auth >= 1.8.0-beta.0, < 1.8.0-beta.5
fixed: better-auth 1.7.16; better-auth 1.8.0-beta.5
class: header / response injection
relevance: high
summary: "better-auth: Email OTP attempt limit can be raced and codes are loosely bound to addresses"
---

# GHSA-2f9c-7xj7-gh55: better-auth: Email OTP attempt limit can be raced and codes are loosely bound to addresses

## What happened
Attempt limit. Guesses that arrive at the same time could be counted as one attempt, so an attacker could make more guesses than allowedAttempts allows. Email change codes. Codes for changing an email address were stored under a key built from both addresses.

## Relevance to nauth
nauth streams responses such as SSE through unchanged; it neither adds nor removes this injection risk, which lives in how the app builds event fields. This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-2f9c-7xj7-gh55
- https://github.com/advisories/GHSA-2f9c-7xj7-gh55
