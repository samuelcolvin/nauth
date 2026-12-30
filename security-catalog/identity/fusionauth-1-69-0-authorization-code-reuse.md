---
id: fusionauth-1-69-0-authorization-code-reuse
project: fusionauth
category: identity
published: 2026-08-18
severity: unknown
cvss: unknown
affected: "< 1.69.0"
fixed: "1.69.0"
class: auth bypass
relevance: high
summary: "FusionAuth 1.69.0 fixed an issue where an OAuth authorization code could be redeemed more than once in limited circumstances."
---

# fusionauth-1-69-0-authorization-code-reuse: Authorization code could be used more than once

## What happened
Among the 1.69.0 security fixes is one where an authorization code could be used more than once in limited circumstances. The notes do not say what those circumstances were; a race between concurrent token requests is the usual cause.

## Relevance to nauth
High: I checked src/gateway/oauth.rs use_once(): it marks the code used inside store.consume() with a closure that refuses a code whose used field is already set, so correctness depends on consume() being an atomic compare-and-swap in src/store.rs for every backend (S3, GCS, Azure, directory) and not just in the cache. Note that a store error returns Ok(false) (refused), which is the safe choice; also confirm that a reused code revokes the tokens it issued, as RFC 9700 recommends.

## References
- https://fusionauth.io/docs/release-notes
