---
id: GHSA-w8pq-w3vf-3w7r
project: Envoy Gateway
category: proxy-webserver
published: 2026-12-16
severity: medium
cvss: 6.4
affected: ">= 1.1.0, < 1.9.5; >= 1.10.0, < 1.10.1"
fixed: 1.9.5, 1.10.1
class: cross-namespace reference bypass
relevance: low
summary: "EnvoyProxy telemetry sink backendRefs could point at Services in other namespaces without a ReferenceGrant"
---

# GHSA-w8pq-w3vf-3w7r: EnvoyProxy telemetry sink backendRefs bypass ReferenceGrant, allowing unauthorized cross-namespace service targeting

## What happened
Access log, tracing and metrics sink backendRefs in EnvoyProxy accepted Services in other namespaces without a ReferenceGrant from the target namespace. A tenant could send logs, traces or metrics from the shared proxy to a Service in a namespace they did not own.

## Relevance to nauth
Kubernetes multi-tenancy issue; nauth has no analogue. Low relevance.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-w8pq-w3vf-3w7r
