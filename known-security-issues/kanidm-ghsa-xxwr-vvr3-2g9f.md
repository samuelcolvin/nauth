---
id: GHSA-xxwr-vvr3-2g9f
project: Kanidm
category: identity-proxy
published: 2026-05-14
severity: critical
cvss: 9.3
affected: < 1.9.3, 1.10.1
fixed: >= 1.9.4, >= 1.10.2
class: privilege escalation
relevance: low
summary: "kanidm's access check treated a Modify::Set-only request as touching no attributes, allowing arbitrary writes"
---

# GHSA-xxwr-vvr3-2g9f: Incorrect handling of set modifications allows authenticated arbitrary writes to database content

## What happened
A wildcard match arm meant that attributes changed by Modify::Set, which SCIM uses to replace whole value sets, were left out of the sets of attributes checked against write permissions. A request containing only Set operations produced empty sets, and an empty set is a subset of anything, so the check passed. Any authenticated user could edit any object they could read, including group memberships, and gain full admin.

## Relevance to nauth
nauth's SCIM in src/scim.rs is admin-only behind guard! with a single admin role, so there is no per-attribute permission check to get wrong. The general warning about catch-all match arms in authorization code applies to Source::accepts() in src/auth.rs, which should keep listing kinds explicitly.

## References
- https://github.com/kanidm/kanidm/security/advisories/GHSA-xxwr-vvr3-2g9f
