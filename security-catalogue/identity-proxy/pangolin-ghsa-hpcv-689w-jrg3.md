---
id: GHSA-hpcv-689w-jrg3
project: Pangolin
category: identity-proxy
published: 2026-11-16
severity: critical
cvss: 9.9
affected: ">= 1.10.0, < 1.26.0"
fixed: "1.26.0"
class: injection
relevance: low
summary: "Unescaped target path interpolated into Traefik router rules lets org users inject Host() clauses for other orgs"
---

# GHSA-hpcv-689w-jrg3: Traefik routing-rule injection via an unvalidated target path

## What happened

Pangolin built Traefik rules by string interpolation of a target path with no validation. A user able to edit targets in their own org could inject rule syntax such as another org's Host() and steal its traffic.

## Relevance to nauth

nauth does not generate config for another proxy; it routes everything to one upstream. Not applicable.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-hpcv-689w-jrg3
