---
id: GHSA-4x4c-384x-386f
project: authentik
category: identity
published: 2026-11-25
severity: medium
cvss: 6.5
affected: "<= 2026.5.8; <= 2026.8.6"
fixed: 2026.5.9, 2026.8.7
class: SSRF
relevance: low
summary: "Testing an authentik webhook notification transport returned the target server full response, letting non-superusers read internal services."
---

# GHSA-4x4c-384x-386f: Webhook responses disclosed by notification transport tests

## What happened
The test action for webhook notification transports returned the body of the response, not just a status. Non-superusers allowed to edit transports could point them at internal URLs and read the responses.

## Relevance to nauth
nauth has no webhooks and makes outbound requests only to fixed provider endpoints (src/gateway/login.rs) and its object store (src/store.rs). Not applicable.

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-4x4c-384x-386f
