---
id: GHSA-j32m-3vr4-9ghw
project: Pangolin
category: identity-proxy
published: 2026-11-19
severity: medium
cvss: unknown
affected: "< 1.27.0"
fixed: "1.27.0"
class: IDOR
relevance: low
summary: "Missing domain access check and resourceId validation allow cross-org domain reads and rule deletion"
---

# GHSA-j32m-3vr4-9ghw: Cross-org domain read IDOR + cross-resource rule deletion IDOR: missing verifyDomainAccess and resourceId validation (CWE-639)

## What happened

Three Pangolin endpoints lacked checks their siblings had: one read domains by id ignoring the org in the path, and others deleted resource rules without checking which resource they belonged to.

## Relevance to nauth

nauth has no organisations; admin operations in src/admin.rs are gated by a single admin role. Not applicable.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-j32m-3vr4-9ghw
