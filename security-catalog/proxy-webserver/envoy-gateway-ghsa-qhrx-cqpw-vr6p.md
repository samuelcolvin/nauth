---
id: GHSA-qhrx-cqpw-vr6p
project: Envoy Gateway
category: proxy-webserver
published: 2026-09-29
severity: high
cvss: 7.2
affected: "<1.8.5, <1.9.2"
fixed: 1.8.5, 1.9.2
class: privilege escalation (unrestricted patch)
relevance: low
summary: "EnvoyProxy deployment patches were applied as strategic-merge patches with no field allowlist, letting tenants add hostPath, hostNetwork or privileged containers"
---

# GHSA-qhrx-cqpw-vr6p: EnvoyProxy strategic-merge patch applied to Deployment without field allowlist

## What happened
The patch field on EnvoyProxy envoyDeployment was applied as a strategic-merge patch over the whole Deployment by a controller allowed to manage Deployments in its namespace, with only a well-formedness check. A tenant could inject hostPath mounts, hostNetwork, hostPID, privileged containers or another service account.

## Relevance to nauth
Kubernetes RBAC issue; nauth has no analogue. Low relevance.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-qhrx-cqpw-vr6p
