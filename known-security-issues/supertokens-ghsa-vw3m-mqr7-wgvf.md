---
id: GHSA-vw3m-mqr7-wgvf
project: SuperTokens
category: identity-proxy
published: 2026-11-09
severity: low
cvss: 3.7
affected: >= 12.0.0, < 12.0.12; >= 12.1.0, < 12.1.3; >= 12.2.0, < 12.2.2; >= 12.3.0, < 12.3.2; >= 12.4.0, < 12.4.2
fixed: 12.0.12, 12.1.3, 12.2.2, 12.3.2, 12.4.2
class: race condition
relevance: low
summary: "SuperTokens Core in PostgreSQL LEGACY mode allowed concurrent account-linking requests to create two primary users with the same email"
---

# GHSA-vw3m-mqr7-wgvf: Account linking in PostgreSQL LEGACY migration mode: concurrent requests can create two primary users with the same email

## What happened

With PostgreSQL in the default LEGACY migration mode and READ COMMITTED transactions from core 12.0, account-linking uniqueness checks were plain SELECTs. Two concurrent operations on different users with the same email, phone or third-party identity could both see no conflict and commit, leaving duplicate primary users in one tenant.

## Relevance to nauth

nauth relies on unique emails to map a sign-in to a user. admit() in src/login.rs handles concurrent first sign-ins via OpError::Conflict from create_user, which depends on the store's create-if-absent email index in src/ops.rs/src/store.rs; that is the right design, provided every path that creates or changes a user's email (admin, SCIM) uses the same index.

## References

- https://github.com/supertokens/supertokens-core/security/advisories/GHSA-vw3m-mqr7-wgvf
