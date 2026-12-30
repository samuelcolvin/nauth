---
id: GHSA-2pq4-jqvf-f7qj
project: Logto
category: identity
published: 2026-11-09
severity: medium
cvss: 6.5
affected: "<= 1.45.0"
fixed: "1.46.0"
class: race condition
relevance: high
summary: "Concurrent token requests could redeem one Logto authorization code, or one pushed request_uri, more than once."
---

# GHSA-2pq4-jqvf-f7qj: Concurrent requests can redeem one authorization code or pushed request_uri more than once

## What happened
Logto's OIDC database adapter read an authorization code, checked it had not been consumed, and marked it consumed in separate steps. Concurrent token requests could all pass the check and each receive tokens, defeating single use and the replay detection that would normally revoke tokens. The same race applied to PAR request_uri values. The attacker still needs the code plus its PKCE verifier or the client secret.

## Relevance to nauth
nauth relies on the same guarantee for authorization codes and refresh tokens. `use_once()` in src/gateway/oauth.rs calls `Store::consume()` in src/store.rs, which writes with a version precondition (or a create-only `.used` marker for the directory backend) so only one concurrent caller wins, and `probe()` checks that the store really enforces conditional writes. Worth a concurrent test that fires parallel token requests for one code and expects exactly one success.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-2pq4-jqvf-f7qj
