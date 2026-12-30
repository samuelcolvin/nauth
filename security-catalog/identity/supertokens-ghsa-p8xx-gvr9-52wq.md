---
id: GHSA-p8xx-gvr9-52wq
project: SuperTokens
category: identity
published: 2026-11-09
severity: medium
cvss: 5.3
affected: ">= 3.0.0, < 11.0.0; >= 11.0.0, < 11.0.10; >= 11.1.0, < 11.1.5; >= 11.2.0, < 11.2.5; >= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 11.0.10, 11.1.5, 11.2.5, 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: info disclosure
relevance: low
summary: "SuperTokens Core dashboard and email-password sign-in revealed whether an email had an account via timing and an early suspension status"
---

# GHSA-p8xx-gvr9-52wq: Dashboard and email-password sign-in reveal whether an email has an account through response timing and the dashboard suspension status

## What happened

SuperTokens Core's dashboard and email-password sign-in only ran the password hash for existing accounts, so unknown emails returned faster by about one hash. The dashboard also checked suspension before the password and returned a distinct suspended error for an existing suspended user with any password. Both allowed account enumeration.

## Relevance to nauth

nauth has no passwords; sign-in is delegated to Google/GitHub. Its credential check in src/gateway/auth.rs check() returns None for every failure and compares HMACs in constant time via src/crypto.rs, though an unknown key id returns after a store miss without an HMAC, which only reveals whether a random id exists.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-p8xx-gvr9-52wq
