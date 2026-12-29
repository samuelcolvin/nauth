---
id: GHSA-gmx8-fhfh-mgjx
project: Envoy Gateway
category: proxy-webserver
published: 2026-09-29
severity: critical
cvss: 9.9
affected: "< 1.8.5, < 1.9.2"
fixed: 1.8.5, 1.9.2
class: privilege escalation
relevance: low
summary: "In ControllerNamespace mode a namespace admin could make Envoy Gateway run a proxy pod under the controller or certgen service account, gaining cluster-wide Secret access"
---

# GHSA-gmx8-fhfh-mgjx: Privilege escalation from namespace admin to cluster-wide Secret reader via EnvoyProxy CR

## What happened
With ControllerNamespace mode, a user who could create Gateway and EnvoyProxy resources could have Envoy Gateway deploy a proxy pod in the controller namespace using the envoy-gateway or envoy-gateway-certgen service account. The projected token gave cluster-wide Secret read access and the ability to delete or replace other proxy Deployments.

## Relevance to nauth
Kubernetes RBAC issue; nauth has no analogue. Low relevance.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-gmx8-fhfh-mgjx
