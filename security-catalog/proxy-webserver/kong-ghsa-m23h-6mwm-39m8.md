---
id: GHSA-m23h-6mwm-39m8
project: Kong Kubernetes Ingress Controller
category: proxy-webserver
published: 2026-05-13
severity: medium
cvss: 5.6
affected: v3.5.6, v3.4.13 (per advisory)
fixed: 3.4.14, 3.5.7
class: secret exfiltration (Kubernetes authz)
relevance: low
summary: "In managed GatewayClass mode KIC skipped ReferenceGrant checks, letting a namespaced Gateway author pull TLS keys from other namespaces"
---

# GHSA-m23h-6mwm-39m8: Cross-namespace TLS Secret exfiltration in managed-mode Gateways

## What happened
In managed mode (no unmanaged annotation on the GatewayClass) the KIC Gateway TLS translator skipped the listener status checks that enforce ReferenceGrant. A user who could create Gateways in one namespace could reference a TLS Secret in another namespace and KIC would load its private key into the Kong data plane configuration.

## Relevance to nauth
Kubernetes control-plane issue; nauth loads its own TLS material from local config (src/tls.rs). Low relevance.

## References
- https://github.com/Kong/kubernetes-ingress-controller/security/advisories/GHSA-m23h-6mwm-39m8
- https://github.com/Kong/kubernetes-ingress-controller/pull/7920
