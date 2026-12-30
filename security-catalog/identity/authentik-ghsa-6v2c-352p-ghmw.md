---
id: GHSA-6v2c-352p-ghmw
project: authentik
category: identity
published: 2026-11-25
severity: high
cvss: 8.7
affected: "<= 2026.5.8; <= 2026.8.6"
fixed: 2026.5.9, 2026.8.7
class: account takeover
relevance: medium
summary: "authentik matched JWTs from federated OIDC sources to existing users by the username claim, so a controllable username let anyone act as any user."
---

# GHSA-6v2c-352p-ghmw: Federated JWTs matched to existing users by username

## What happened
When an OAuth2 provider accepted JWTs from federated OIDC sources, authentik mapped the token to any existing user with the same username. Anyone able to get the source IdP to issue a JWT with a chosen username could impersonate that user, which also converted the account into a service account.

## Relevance to nauth
The nauth analogue is mapping a provider identity to a local user in src/gateway/login.rs admit: it matches by email only when email_verified is true (Google claim; GitHub verified primary). It does not accept third-party JWTs on the proxy. Check that GitHub mapping uses only the verified primary email and that a user-controllable field like name or login is never used for matching.

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-6v2c-352p-ghmw
