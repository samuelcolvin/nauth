---
id: GHSA-v546-3qmg-crjx
project: SuperTokens
category: identity
published: 2026-11-09
severity: medium
cvss: 6.8
affected: ">= 12.0.8, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2"
fixed: 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: race condition
relevance: medium
summary: "SuperTokens Core WebAuthn sign-in options could be consumed twice by concurrent requests, so one assertion produced two sessions"
---

# GHSA-v546-3qmg-crjx: WebAuthn sign-in options can be consumed by two concurrent sign-ins: the same assertion signs in twice

## What happened

Since core 12.0.8 a successful WebAuthn sign-in deletes its options to stop reuse, but the read was unlocked and the delete's row count was not checked. Under PostgreSQL READ COMMITTED, two concurrent sign-ins with the same assertion both verified, the second delete removed nothing, and both returned OK with separate sessions.

## Relevance to nauth

Same class as nauth's single-use codes and refresh tokens. use_once() in src/gateway/oauth.rs relies on Store::consume in src/store.rs, which uses a conditional update against the read version (or a create-if-absent marker for local directories) so only one caller wins, and the store probe refuses backends that ignore conditional writes. A race test exists in store.rs.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-v546-3qmg-crjx
