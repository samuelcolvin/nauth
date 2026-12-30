---
id: GHSA-jfvw-g6vg-jqvf
project: Janssen Project
category: identity
published: 2026-11-02
severity: high
cvss: unknown
affected: "<= 2.5.0"
fixed: ">= 2.6.0"
class: broken access control
relevance: low
summary: "Incomplete fix: Janssen Config API's JWT branch still skipped the external authorization script"
---

# GHSA-jfvw-g6vg-jqvf: Incomplete fix for GHSA-pcjv-8942-54r3: the JWT branch of processAuthorization still never calls the external authorization script

## What happened
The fix for GHSA-pcjv-8942-54r3 made the Config API honor the external authorization script's answer for reference tokens only. The branch handling JWT access tokens still validated scopes and returned before the script was called, so deployments relying on the script for extra checks were still bypassed with a JWT.

## Relevance to nauth
nauth has no pluggable authorization scripts. The broader lesson is that every credential kind must go through the same checks: src/gateway/auth.rs check() handles sessions, static tokens, access tokens and links in one function, and any new kind should not get an early return that skips the user-active or scope checks.

## References
- https://github.com/JanssenProject/jans/security/advisories/GHSA-jfvw-g6vg-jqvf
