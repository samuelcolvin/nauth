---
id: GHSA-4gj5-m54m-9gq6
project: jsonwebtoken (Rust crate)
category: mcp-oauth-jwt
published: 2026-11-13
severity: medium
cvss: unknown
affected: jsonwebtoken <= 11.0.0
fixed: unknown
class: JWT claim validation bypass
relevance: high
summary: "Wrong-typed aud, iss or sub claims skip validation (incomplete GHSA-h395 fix)"
---

# GHSA-4gj5-m54m-9gq6: Wrong-typed aud, iss or sub claims skip validation (incomplete GHSA-h395 fix)

## What happened
The jsonwebtoken (Rust crate) advisory "Wrong-typed aud, iss or sub claims skip validation (incomplete GHSA-h395 fix)" was published on 2026-11-13. jsonwebtoken verifies a token's signature and then checks its claims. The advisory GHSA-h395-gr6q-cpjc fixed a type-confusion bug: an exp or nbf claim sent with the wrong JSON type deserialises into an internal FailedToParse state that the validator treated as "claim absent", so the time check was silently skipped. The fix added an explicit FailedToParse rejection, but only for exp and nbf. The same fall-through is still there for aud, iss and sub. Affected: jsonwebtoken <= 11.0.0. Fixed: unknown.

## Relevance to nauth
nauth depends on this crate directly (Cargo.lock 12.0.0; the advisory lists <= 11.0.0 as affected). src/login.rs google() uses set_audience and set_issuer on Google ID tokens, exactly the checks this bug skipped for wrongly typed aud/iss. Confirm 12.0.0 rejects a non-string iss or a non-string/array aud with a regression test.

## References
- https://github.com/advisories/GHSA-4gj5-m54m-9gq6
- https://github.com/Keats/jsonwebtoken/security/advisories/GHSA-4gj5-m54m-9gq6
