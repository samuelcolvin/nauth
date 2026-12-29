---
id: GHSA-2fvr-33wm-m245
project: Envoy Gateway
category: proxy-webserver
published: 2026-09-29
severity: medium
cvss: 5.3
affected: "<1.8.5,<1.9.2"
fixed: 1.8.5, 1.9.2
class: DoS (panic)
relevance: low
summary: "In GatewayNamespaceMode the xDS server panicked when a TokenReview Extra map lacked the pod-name key, which unbound tokens can trigger"
---

# GHSA-2fvr-33wm-m245: Envoy Gateway Panic in GatewayNamespaceMode

## What happened
With GatewayNamespaceMode, the xDS server authenticated proxies with TokenReview and indexed the pod-name entry of the Extra map. When Extra was present but had no pod-name (possible with unbound tokens on Kubernetes 1.30 and later), it panicked on a nil slice and crashed the xDS server. An attacker able to mint such tokens could repeat it.

## Relevance to nauth
Kubernetes control-plane issue; nauth has no analogue. Low relevance.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-2fvr-33wm-m245
