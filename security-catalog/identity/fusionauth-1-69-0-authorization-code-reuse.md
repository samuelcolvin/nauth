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
High: src/gateway/oauth.rs `exchange` marks the code as used in the same conditional write (`Store::update`) that adds the new tokens, and reads the grant again when another writer was first. So correctness depends on every backend of src/store.rs (S3, GCS, Azure, directory) refusing a stale write. A store error is answered with `server_error` and no tokens. A code that is presented again deletes the grant, and with it the tokens it issued, as RFC 9700 recommends.

## References
- https://fusionauth.io/docs/release-notes
