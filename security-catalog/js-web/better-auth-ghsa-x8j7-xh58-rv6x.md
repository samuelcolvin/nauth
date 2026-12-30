---
id: GHSA-x8j7-xh58-rv6x
project: Better Auth
category: js-web
published: 2026-11-03
severity: medium
cvss: 5.9 (CVSS v3)
affected: "@better-auth/stripe >= 1.2.0-beta.18, < 1.7.16; @better-auth/stripe >= 1.8.0-beta.0, < 1.8.0-beta.5"
fixed: "@better-auth/stripe 1.7.16; @better-auth/stripe 1.8.0-beta.5"
class: authentication / authorization logic
relevance: medium
summary: "@better-auth/stripe: Billing actions can target another customer's Stripe account"
---

# GHSA-x8j7-xh58-rv6x: @better-auth/stripe: Billing actions can target another customer's Stripe account

## What happened
The Stripe plugin stores each user's Stripe customer ID on the user record. That field accepted values from sign-up and profile update requests, so a user could replace their own customer ID with another customer's. The billing portal, checkout, and webhook handling then treated that customer as theirs.

## Relevance to nauth
This is the same class of logic nauth implements itself for Google/GitHub sign-in, sessions and OAuth 2.1 (src/gateway/login.rs, src/gateway/oauth.rs, src/gateway/auth.rs), so it is a useful checklist item for nauth's own code rather than something nauth mitigates for the app.

## References
- https://github.com/better-auth/better-auth/security/advisories/GHSA-x8j7-xh58-rv6x
- https://github.com/advisories/GHSA-x8j7-xh58-rv6x
