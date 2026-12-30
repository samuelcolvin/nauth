---
id: GHSA-crc8-q4hm-4564
project: Logto
category: identity
published: 2026-09-01
severity: high
cvss: 7.3
affected: "<= 1.42.0"
fixed: "1.43.0"
class: account takeover
relevance: low
summary: "A Logto third-party app with only the openid scope could set an initial password on a passwordless, email-less account."
---

# GHSA-crc8-q4hm-4564: Third-party application with only the openid scope can set an initial password on a passwordless, email-less, phone-less account, enabling account takeover

## What happened
Logto let an account with no password, email or phone set a first password without a verification step, so social-only users could add one. The route did not distinguish the first-party Account Center from third-party applications, and only required the openid scope that every third-party client has. A third-party app could therefore set a password and take over such accounts.

## Relevance to nauth
nauth has no passwords and no self-service account API. Does not apply beyond the general point that tokens issued to DCR clients by src/gateway/oauth.rs must not reach admin or account-management routes.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-crc8-q4hm-4564
