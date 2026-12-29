---
id: GHSA-w42f-28h3-998w
project: Envoy Gateway
category: proxy-webserver
published: 2026-09-03
severity: high
cvss: 7.2
affected: "< 1.8.4, <1.9.1"
fixed: 1.8.4, 1.9.1
class: insecure defaults (config replace instead of merge)
relevance: low
summary: "A tenant-supplied container securityContext replaced Envoy Gateway's secure defaults instead of merging, silently dropping them"
---

# GHSA-w42f-28h3-998w: EnvoyProxy container securityContext replaces rather than merges secure defaults, silently dropping baseline security settings

## What happened
When a tenant set a container securityContext in EnvoyProxy, the value replaced the controller's secure default securityContext entirely. Any hardening not repeated by the tenant was silently lost from the proxy pod.

## Relevance to nauth
Kubernetes deployment issue; nauth has no analogue. Low relevance.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-w42f-28h3-998w
