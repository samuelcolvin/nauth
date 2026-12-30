---
id: GHSA-jw8g-8f5p-9pwm
project: authentik
category: identity
published: 2026-11-25
severity: critical
cvss: 9
affected: "<= 2026.5.8; <= 2026.8.6"
fixed: 2026.5.9, 2026.8.7
class: auth bypass
relevance: medium
summary: "When a policy errored (e.g. database disk full), authentik skipped the policy-gated flow stage, letting anyone sign in with just a username."
---

# GHSA-jw8g-8f5p-9pwm: Flow stages skipped on errors during policy execution

## What happened
Flow stages whose display depended on a policy were skipped when policy execution raised an error, even if the binding said to fail closed. During such errors, for example a full database disk, anyone knowing a username or email could sign in without password or second factor.

## Relevance to nauth
nauth must fail closed on store errors. src/gateway/auth.rs check returns None when reading the credential or user fails, which leads to 401 or login, not forwarding. Similar checks worth a look: src/gateway/login.rs admit (store errors during user lookup must refuse sign-in, not create a duplicate), src/gateway/oauth.rs use_once and revoke_family on store failure, and src/gateway/proxy.rs recheck treating errors as revoked.

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-jw8g-8f5p-9pwm
