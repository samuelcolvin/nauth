---
id: GHSA-4jp4-pv69-8pj9
project: SuperTokens
category: identity
published: 2026-11-09
severity: medium
cvss: 6.8
affected: ">= 3.5.0, < 11.0.0; >= 11.0.0, < 11.0.10; >= 11.1.0, < 11.1.5; >= 11.2.0, < 11.2.5; >= 11.3.0, < 11.3.9; >= 11.4.0, < 11.4.9; >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 11.0.10, 11.1.5, 11.2.5, 11.3.9, 11.4.9, 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: session fixation
relevance: medium
summary: "SuperTokens Core left password reset tokens and sessions valid after email, password and login-method changes meant to cut off old access"
---

# GHSA-4jp4-pv69-8pj9: Password reset tokens and sessions outlive the email, password and login-method changes meant to end them

## What happened

Several account changes in SuperTokens Core did not end access issued for the old account state. Password reset tokens survived email and password changes and were not checked against the current email; deleting a primary user's own login method kept its sessions; revoking all sessions missed ones stored under external user ids; and a dashboard sign-in racing a credential change could leave a session behind.

## Relevance to nauth

nauth has no passwords or reset tokens, but the revocation question applies: deactivating or deleting a user or client should end every credential. src/gateway/auth.rs check() rejects credentials of inactive users and access tokens of deleted clients on every request, and src/gateway/proxy.rs rechecks long connections each minute; also verify ops.revoke_all in src/gateway/manage.rs covers sessions, links, tokens and refresh families, and that the store cache TTL does not keep revoked credentials alive.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-4jp4-pv69-8pj9
