---
id: GHSA-p3g5-65f3-544w
project: SuperTokens
category: identity
published: 2026-10-22
severity: medium
cvss: 6.8
affected: ">= 0.13.0, < 0.26.1"
fixed: "0.26.1"
class: privilege escalation
relevance: low
summary: "supertokens-golang FetchAndSetClaim built role and permission claims for the public tenant instead of the session tenant"
---

# GHSA-p3g5-65f3-544w: FetchAndSetClaim builds session claims for the public tenant instead of the session's tenant

## What happened

supertokens-golang's session FetchAndSetClaim always built claims for the tenant "public", ignoring the session's tenant. In multi-tenant apps, refreshing a tenant-scoped claim such as roles or permissions on an existing session stored the user's public-tenant roles, which could grant or remove permissions wrongly.

## Relevance to nauth

nauth has no tenants or roles beyond a single admin role. The identity JWT built in src/gateway/identity.rs from the credential's user should be checked to use the live user record rather than defaults, which it does through auth.rs check().

## References

- https://github.com/supertokens/supertokens-golang/security/advisories/GHSA-p3g5-65f3-544w
