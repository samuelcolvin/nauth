---
id: GHSA-jxm6-79pf-q98c
project: Janssen Project
category: identity-proxy
published: 2026-09-07
severity: high
cvss: unknown
affected: < 2.0.0
fixed: >= 2.0.0
class: IDOR
relevance: low
summary: "Janssen Config API let low-privileged users read other users' profiles and change their passwords by INUM"
---

# GHSA-jxm6-79pf-q98c: Broken Object Level Authorization (BORA/IDOR) on User Profile Retrieval and Password Modification

## What happened
The Janssen Config API user endpoints did not compare the caller's identity with the target user's INUM. Any authenticated low-privileged user could fetch another user's profile and PATCH their password, taking over the account.

## Relevance to nauth
nauth has no user self-service endpoints; all user management in src/admin.rs and src/scim.rs requires an admin credential, and there is a single admin role. Not applicable.

## References
- https://github.com/JanssenProject/jans/security/advisories/GHSA-jxm6-79pf-q98c
