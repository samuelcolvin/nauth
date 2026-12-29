---
id: GHSA-ghcc-479c-r5fh
project: Janssen Project
category: identity-proxy
published: 2026-09-07
severity: high
cvss: unknown
affected: "<= 2.3.0"
fixed: ">= 2.4.0"
class: broken access control
relevance: medium
summary: "Janssen Config API kept honouring access tokens after the user's admin role was revoked"
---

# GHSA-ghcc-479c-r5fh: Broken Access Control: API Authorization Bypass Following Role Revocation

## What happened
When an admin role was removed from a Janssen user, the Admin UI stopped working for them but their existing bearer token still authorised Config API management calls until it expired. The API relied on role claims baked into the token or on state captured at issue time instead of re-checking current permissions.

## Relevance to nauth
nauth's src/auth.rs check() looks up every credential in the store on each request and checks the user is still active, and src/admin.rs caller() requires the nauth:admin scope from that live record, so removing an admin client should take effect immediately. Worth a test that an access token issued to a removed admin, and long-lived WebSocket connections rechecked in src/proxy.rs, stop working.

## References
- https://github.com/JanssenProject/jans/security/advisories/GHSA-ghcc-479c-r5fh
