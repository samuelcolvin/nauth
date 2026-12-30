---
id: GHSA-3xj6-982x-2r3g
project: Logto
category: identity
published: 2026-11-09
severity: medium
cvss: 6.5
affected: "<= 1.45.0"
fixed: "1.46.0"
class: race condition
relevance: high
summary: "Logto one-time tokens could be verified twice concurrently because the consuming UPDATE did not require the status to still be active."
---

# GHSA-3xj6-982x-2r3g: One-time token can be verified twice concurrently due to missing status predicate in UPDATE query

## What happened
`verifyOneTimeToken()` read a token as active, validated it, then updated it to consumed with no condition on its current status. Under read-committed isolation two concurrent requests could both see it as active and both succeed. That let a password-reset or magic-link token be used twice, for example to open two reset sessions.

## Relevance to nauth
nauth's single-use credentials (authorization codes, rotating refresh tokens) go through `use_once()` in src/gateway/oauth.rs and `Store::consume()` in src/store.rs, which makes the write conditional on the version read, the property Logto was missing. Check any other single-use flow (for example temporary links in src/gateway/auth.rs, if any are single-use) uses the same path rather than a read-then-write.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-3xj6-982x-2r3g
