---
id: cloudflare-containers-cross-tenant-disk-exposure
project: Cloudflare Containers
category: cloud-platforms
published: 2026-09-24
severity: unknown
cvss: unknown
affected: unknown
fixed: Remediated by Cloudflare
class: cross-tenant data exposure
relevance: low
exploited: "no"
summary: "Researchers at Accomplish found Cloudflare Containers could expose residual disk data from previous workloads to new tenants."
---

# cloudflare-containers-cross-tenant-disk-exposure: Residual disk data exposed between Containers workloads

## What happened
External researchers reported through the bug bounty that a new Cloudflare Containers workload could read leftover disk contents from a previous workload. Cloudflare published a write-up describing the issue and its remediation and said it had no evidence customer data was compromised.

## Relevance to nauth
Not a code-path match for nauth; the lesson is operational: keep NAUTH_SECRET and provider credentials out of reach of internal tools, and make revocation of sessions and tokens fast.

## References
- https://blog.cloudflare.com/containers-cross-tenant-vulnerability/
