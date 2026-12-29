---
id: GHSA-jvg3-hj7x-crcp
project: Pangolin
category: identity-proxy
published: 2026-11-30
severity: high
cvss: unknown
affected: "< 1.27.2"
fixed: "1.27.2"
class: IDOR
relevance: low
summary: "Device approval decisions applied to any org's pending approval because the org join compared a column to itself"
---

# GHSA-jvg3-hj7x-crcp: Pangolin: a device-approval decision is applied to any org's approval, not the one in the URL

## What happened

Pangolin's approval handler looked up approvals by id with a join whose condition was always true, so the org in the URL was never enforced. An admin of one org could approve or deny device approvals in another.

## Relevance to nauth

nauth has no device approvals or tenants. Not applicable.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-jvg3-hj7x-crcp
