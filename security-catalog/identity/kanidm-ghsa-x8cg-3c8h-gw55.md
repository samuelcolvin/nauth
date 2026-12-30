---
id: GHSA-x8cg-3c8h-gw55
project: Kanidm
category: identity
published: 2026-05-27
severity: low
cvss: 2.3
affected: none (per the record)
fixed: 1.11.0-dev
class: account takeover
relevance: high
summary: "kanidm's OAuth2 trust login did not check the upstream subject matched the account the login was started for"
---

# GHSA-x8cg-3c8h-gw55: Oauth2 trust login provider subject not validated

## What happened
In kanidm's OAuth2 trust (upstream provider) login, the expected upstream user was only sent as a login_hint. After the callback kanidm accepted any successful token response, so someone who authenticated upstream as a different account could finish a login that had been started for a victim's local account and receive a session for the victim.

## Relevance to nauth
nauth's provider sign-in in src/gateway/login.rs does not start from a chosen local account; it identifies the user from the provider's verified email and admit() then looks that user up, so the identity always comes from the provider response. Worth confirming nothing from the state cookie (other than next) influences which user is signed in.

## References
- https://github.com/kanidm/kanidm/security/advisories/GHSA-x8cg-3c8h-gw55
