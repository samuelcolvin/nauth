---
id: GHSA-9jf6-h455-mjxr
project: Pangolin
category: identity
published: 2026-11-30
severity: medium
cvss: unknown
affected: "< 1.27.2"
fixed: "1.27.2"
class: auth bypass
relevance: medium
summary: "Deleting a role leaves its members' devices with access to private resources until an unrelated cache rebuild"
---

# GHSA-9jf6-h455-mjxr: Deleting a role does not revoke its members' device access to private resources

## What happened

Pangolin's role deletion moved users to a replacement role but only rebuilt access caches for machine clients, not users' own devices. Those devices kept access to resources the deleted role granted until some other event rebuilt them.

## Relevance to nauth

The analogous nauth concern is revocation reaching cached and long-lived access: src/store.rs caches records for a TTL, and src/gateway/proxy.rs rechecks credentials once a minute on long connections. Check that deactivating a user or deleting a client in src/gateway/manage.rs invalidates the cache and ends WebSockets/SSE promptly.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-9jf6-h455-mjxr
