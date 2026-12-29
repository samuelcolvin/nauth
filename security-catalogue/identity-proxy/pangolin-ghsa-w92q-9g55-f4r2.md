---
id: GHSA-w92q-9g55-f4r2
project: Pangolin
category: identity-proxy
published: 2026-11-19
severity: high
cvss: 8.2
affected: ">= 1.10.0, < 1.27.0"
fixed: "1.27.0"
class: auth bypass
relevance: low
summary: "Inverted hostname-uniqueness check lets any org create a resource on another org's hostname"
---

# GHSA-w92q-9g55-f4r2: Inverted hostname-uniqueness check lets any organization create a resource on another organization's exact hostname, contesting its Traefik route

## What happened

Pangolin's check meant to stop two resources claiming the same hostname had its branches swapped, so ordinary HTTP resources were only compared against inference resources. Any org could register another org's exact hostname and contest its route.

## Relevance to nauth

nauth serves one configured site; there are no user-created hostnames. Not applicable.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-w92q-9g55-f4r2
