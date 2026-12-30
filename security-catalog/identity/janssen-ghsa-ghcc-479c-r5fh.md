---
id: GHSA-ghcc-479c-r5fh
project: Janssen Project
category: identity
published: 2026-09-07
severity: high
cvss: unknown
affected: "<= 2.3.0"
fixed: ">= 2.4.0"
class: broken access control
relevance: medium
summary: "Janssen Config API kept honoring access tokens after the user's admin role was revoked"
---

# GHSA-ghcc-479c-r5fh: Broken Access Control: API Authorization Bypass Following Role Revocation

## What happened
When an admin role was removed from a Janssen user, the Admin UI stopped working for them but their existing bearer token still authorized Config API management calls until it expired. The API relied on role claims baked into the token or on state captured at issue time instead of re-checking current permissions.

## Relevance to nauth
src/gateway/auth.rs `Auth::check` finds the record of every credential on each request and checks that the user is still active, and src/admin/caller.rs `caller` finds the admin's. A removed admin's JWTs are refused, on other instances once `lifetimes.cache` has passed. The tokens and links that the admin made for users stay valid, as `known-security-issues.md` says. Long-lived responses and WebSocket connections are checked again every minute.

## References
- https://github.com/JanssenProject/jans/security/advisories/GHSA-ghcc-479c-r5fh
