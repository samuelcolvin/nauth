---
id: GHSA-688q-3jc9-xcwj
project: Logto
category: identity
published: 2026-12-07
severity: high
cvss: 7.5
affected: ">= 1.43.0, <= 1.46.0"
fixed: "1.47.0"
class: DoS
relevance: medium
summary: "With Client ID Metadata Documents on, Logto fetched sector_identifier_uri and jwks_uri responses with no size limit, letting one request exhaust memory."
---

# GHSA-688q-3jc9-xcwj: A client ID metadata document can make the Logto server read an unlimited response and run out of memory

## What happened
When Client ID Metadata Document support was on, anyone could name an HTTPS metadata URL as client_id in an unauthenticated authorization request. That document was size-limited, but the sector_identifier_uri and jwks_uri it pointed to were fetched with no body limit. An attacker-controlled server could return an enormous response and drive the process out of memory.

## Relevance to nauth
nauth does not fetch client metadata or client jwks_uri; DCR in src/gateway/oauth.rs takes a request body and never dereferences client URLs. It does read provider responses (JWKS in `find()`, token and user responses in src/gateway/login.rs) with reqwest `.json()` and no explicit cap; those are fixed Google and GitHub endpoints, so the risk is small, but pre-auth bodies such as register and token should stay under a size limit.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-688q-3jc9-xcwj
