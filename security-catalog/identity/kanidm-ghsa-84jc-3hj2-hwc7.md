---
id: GHSA-84jc-3hj2-hwc7
project: Kanidm
category: identity
published: 2026-04-30
severity: medium
cvss: 6.9
affected: "< 1.9.2 (kanidmd_lib)"
fixed: ">= 1.9.3"
class: DoS
relevance: medium
summary: "kanidm validated uploaded images before checking authorization, exposing a panicking PNG parser to anonymous users"
---

# GHSA-84jc-3hj2-hwc7: Image upload validators run before authorization; PNG validator panics on malformed input

## What happened
Two kanidm image upload handlers ran the image validator on the request body before the ACL check that limits uploads to admins. The PNG validator panicked on very short inputs or huge chunk lengths. On a default build the panic only killed the request task, but a panic=abort build would turn it into an unauthenticated process crash.

## Relevance to nauth
nauth has no image uploads, but the ordering point is relevant: admin handlers in src/admin/api.rs that take axum::Json extractors deserialize the body before the admin! macro runs, and src/gateway/oauth.rs registration parses bodies unauthenticated. That is acceptable only because the 64 KiB body limit (`endpoints::BODY_LIMIT`) bounds the input and serde_json does not panic on bad input; keep that limit in place on nauth's own routes.

## References
- https://github.com/kanidm/kanidm/security/advisories/GHSA-84jc-3hj2-hwc7
