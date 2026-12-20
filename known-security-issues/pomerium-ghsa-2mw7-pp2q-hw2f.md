---
id: GHSA-2mw7-pp2q-hw2f
project: Pomerium
category: identity-proxy
published: 2026-12-14
severity: medium
cvss: 6
affected: at commit f01b40b0 and earlier
fixed: v0.34.3, main
class: auth bypass
relevance: low
summary: "Kubernetes impersonation proxy could be bypassed to call the API server as Pomerium's service account"
---

# GHSA-2mw7-pp2q-hw2f: Kubernetes Impersonation Bypass

## What happened

Pomerium's Kubernetes API integration impersonates users via a service account. A flaw let requests skip impersonation and run with the service account's own permissions, which matters when that account has more than impersonate rights.

## Relevance to nauth

nauth has no Kubernetes integration. Not applicable.

## References

- https://github.com/pomerium/pomerium/security/advisories/GHSA-2mw7-pp2q-hw2f
