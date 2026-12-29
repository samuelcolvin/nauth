---
id: fusionauth-1-65-0-security-fixes
project: fusionauth
category: identity-proxy
published: 2026-04-30
severity: unknown
cvss: unknown
affected: "< 1.65.0"
fixed: "1.65.0"
class: multiple
relevance: low
summary: "FusionAuth 1.65.0 fixed tenant-scoped API key overreach, hidden global keys, a directory traversal, and email enumeration via forgot-password cookies."
---

# fusionauth-1-65-0-security-fixes: API key scoping, directory traversal and email enumeration fixes

## What happened
1.65.0 removed tenant-scoped API key access to installation-wide endpoints, stopped global keys from being hidden by marking them internal, restricted internal-only endpoints such as /api/cache/reload, and fixed a tenant-scoped key adding an identity provider to an application in another tenant. It also fixed a directory traversal that could expose files outside the web root, an email enumeration through cookies set by the forgot-password flow, a FIPS mode race on cluster bootstrap, and removed shell access from the Docker user.

## Relevance to nauth
Mostly not applicable (no tenants, no password reset). nauth serves no files from disk; the directory object store in src/store.rs builds paths from credential ids, so check those ids are validated before being joined to the directory root.

## References
- https://fusionauth.io/docs/release-notes
