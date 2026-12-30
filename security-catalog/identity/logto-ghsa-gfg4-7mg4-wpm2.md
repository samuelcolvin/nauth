---
id: GHSA-gfg4-7mg4-wpm2
project: Logto
category: identity
published: 2026-11-09
severity: critical
cvss: 9.1
affected: "@logto/connector-apple >= 1.2.0, <= 1.6.10; logto-io/logto >= 1.14.0, <= 1.45.0"
fixed: "@logto/connector-apple 1.6.11; logto-io/logto 1.46.0"
class: account takeover
relevance: high
summary: "Logto Apple connector took the email from an unsigned form field instead of the signed ID token, allowing account takeover."
---

# GHSA-gfg4-7mg4-wpm2: Apple connector trusts the unsigned user.email form field, allowing account takeover

## What happened
Apple posts back both a signed ID token and a plain `user` form field, relayed by the browser. Logto's Apple connector preferred the email in the unsigned field, so the person signing in could replace it with any address. With their own Apple ID an attacker could sign into a victim's existing account matched by email, or register first under the victim's address.

## Relevance to nauth
nauth matches users by email in `admit()` (src/gateway/login.rs), so where the email comes from is critical. The Google path reads email and `email_verified` only from the validated id_token claims, and the GitHub path from the authenticated `/user/emails` API; neither reads callback query fields beyond `code`, `state` and `error`. Any new provider must follow the same rule.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-gfg4-7mg4-wpm2
