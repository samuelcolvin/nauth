---
id: GHSA-g9hc-mm35-wh9v
project: authentik
category: identity-proxy
published: 2026-11-25
severity: high
cvss: 8.7
affected: "<= 2026.5.8; <= 2026.8.6"
fixed: 2026.5.9, 2026.8.7
class: MFA bypass
relevance: low
summary: "authentik SMS authenticator setup sent the one-time code to a phone number chosen by the requester instead of the number the flow had set."
---

# GHSA-g9hc-mm35-wh9v: Recipient override in the SMS authenticator

## What happened
If a flow set or restricted the phone number before SMS authenticator enrollment, the setup step still accepted a number from the request. Someone with a user password who had not yet enrolled SMS could register their own phone and sign in.

## Relevance to nauth
nauth has no passwords, MFA or SMS. Not applicable.

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-g9hc-mm35-wh9v
