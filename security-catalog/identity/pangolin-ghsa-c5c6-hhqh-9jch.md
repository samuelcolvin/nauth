---
id: GHSA-c5c6-hhqh-9jch
project: Pangolin
category: identity
published: 2026-11-30
severity: medium
cvss: 5
affected: "< 1.27.2"
fixed: "1.27.2"
class: IDOR
relevance: low
summary: "Any authenticated user can read other orgs' round-trip message status by sequential message id"
---

# GHSA-c5c6-hhqh-9jch: Cross-organization information disclosure on GET /ws/round-trip-message/:messageId via a sequential, unauthenticated-by-ownership message ID

## What happened

Pangolin's round-trip-message endpoint returned SSH/PAM connection status and error text for any message id to any logged-in user, without checking org ownership. The fix also restricted who could mark messages complete.

## Relevance to nauth

nauth has no multi-tenant data or sequential ids; its credential ids are random (src/gateway/keys.rs). Not applicable.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-c5c6-hhqh-9jch
