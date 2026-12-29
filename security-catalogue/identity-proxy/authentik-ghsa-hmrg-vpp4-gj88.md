---
id: GHSA-hmrg-vpp4-gj88
project: authentik
category: identity-proxy
published: 2026-07-15
severity: medium
cvss: 5.4
affected: "<= 2026.2.5; <= 2026.5.4"
fixed: 2026.2.6, 2026.5.5
class: missing authorization
relevance: low
summary: "authentik Shared Signals Framework checked permission only when creating a stream, not when reading, changing or deleting one."
---

# GHSA-hmrg-vpp4-gj88: Broken access control in Shared Signals Framework stream management

## What happened
In enterprise deployments using SSF, creating a stream required a provider permission, but operations on existing streams did no equivalent check. A low-privileged user with an access token for the linked application could read, modify, disable or delete its event streams.

## Relevance to nauth
nauth has no Shared Signals or event streams. The general point (check authorisation on every operation, not just create) applies to src/admin.rs routes, which each call the admin guard.

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-hmrg-vpp4-gj88
