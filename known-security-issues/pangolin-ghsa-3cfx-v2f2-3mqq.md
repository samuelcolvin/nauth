---
id: GHSA-3cfx-v2f2-3mqq
project: Pangolin
category: identity-proxy
published: 2026-11-19
severity: critical
cvss: 9.9
affected: < 1.27.0
fixed: 1.27.0
class: IDOR
relevance: low
summary: "Access middlewares resolve objects from query parameters while handlers use the path id, allowing cross-org takeover"
---

# GHSA-3cfx-v2f2-3mqq: Cross-organization takeover: access-control middlewares resolve the object from query parameters while handlers use the path id, allowing any user to read, modify and mint access tokens for any org's resources

## What happened

Pangolin's authorisation middlewares looked up the target object from params, body or query and preferred an orgId/niceId pair, whereas handlers read only the path id. Supplying query parameters naming one's own resource made the check pass while the handler acted on any other organisation's resource, including minting access tokens.

## Relevance to nauth

nauth has no multi-tenancy; admin routes in src/admin.rs are all-or-nothing for the single admin role. The general lesson, authorise the same identifier the handler acts on, applies to src/admin.rs and src/scim.rs handlers taking ids from paths.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-3cfx-v2f2-3mqq
