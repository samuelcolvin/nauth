---
id: GHSA-qq3r-g9v7-4853
project: SuperTokens
category: identity
published: 2026-11-09
severity: high
cvss: 7.7
affected: ">= 7.0.0, < 11.0.0; >= 11.0.0, < 11.0.10; >= 11.1.0, < 11.1.5; >= 11.2.0, < 11.2.5; >= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 11.0.10, 11.1.5, 11.2.5, 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: account takeover
relevance: low
summary: "SuperTokens Core third-party sign-in rewrote the email of another tenant's user and could mark verified an email the provider did not vouch for"
---

# GHSA-qq3r-g9v7-4853: Third-party sign-in can rewrite another tenant's user's email and mark an email verified that the provider did not vouch for

## What happened

SuperTokens Core's third-party sign-in updated a login method's email keyed on the provider identity across the whole app, so a sign-in in one tenant rewrote the email of another tenant's user with the same identity, skipping that user's checks. With isVerified true it also marked verified the email it read back after the update rather than the one in the request, so a concurrent sign-in with a different unverified email could get that one verified.

## Relevance to nauth

nauth has no tenants and does not store provider subject ids; it trusts the verified email from the same provider response it validated (src/gateway/login.rs google_verified()/github_verified() feeding admit()). It never updates a stored email from a sign-in, so neither flaw has a direct counterpart.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-qq3r-g9v7-4853
