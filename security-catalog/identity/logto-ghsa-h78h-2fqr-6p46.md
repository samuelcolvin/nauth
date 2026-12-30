---
id: GHSA-h78h-2fqr-6p46
project: Logto
category: identity
published: 2026-12-07
severity: medium
cvss: 6.5
affected: "@logto/core >= 1.36.0, <= 1.46.0; @logto/core-kit >= 2.12.0, <= 2.14.0"
fixed: "@logto/core 1.47.0; @logto/core-kit 2.15.0"
class: DoS
relevance: low
summary: "Logto turned wildcard email list entries and redirect URIs into regexes with exponential matching time, letting an admin stall the server."
---

# GHSA-h78h-2fqr-6p46: Wildcard email blocklist entries and redirect URIs can block the Logto server

## What happened
Logto allowed `*` wildcards in email allow/block lists and in application redirect URIs, converting each into a regex fragment. With several wildcards, failed matches took time that grew with the input length to the power of the wildcard count. A tenant admin could save such a pattern and then stall the shared process with unauthenticated requests.

## Relevance to nauth
nauth does not support wildcards in redirect URIs; `redirect_uri_ok()` and the authorize-time comparison in src/gateway/oauth.rs use URL parsing and exact matching, and signup domains in src/gateway/login.rs are compared with `eq_ignore_ascii_case`. Low relevance.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-h78h-2fqr-6p46
