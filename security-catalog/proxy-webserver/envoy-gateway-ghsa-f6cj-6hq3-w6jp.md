---
id: GHSA-f6cj-6hq3-w6jp
project: Envoy Gateway
category: proxy-webserver
published: 2026-12-16
severity: medium
cvss: 6.5
affected: ">= 1.7.0, < 1.9.5; >= 1.10.0, < 1.10.1"
fixed: 1.9.5, 1.10.1
class: DoS (panic)
relevance: low
summary: "A SecurityPolicy whose external service backendRefs all had weight 0 produced an empty slice that xDS translation indexed, panicking the controller"
---

# GHSA-f6cj-6hq3-w6jp: All-zero-weight external service backendRefs cause a panic in xDS translation

## What happened
A tenant allowed to create a SecurityPolicy (extAuth, OIDC or JWKS) could give external service backendRefs that all had weight 0. Translation skipped all of them, validation did not reject the empty result, and cluster creation indexed element 0 and panicked.

## Relevance to nauth
Kubernetes control-plane crash; nauth has no analogue. Low relevance.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-f6cj-6hq3-w6jp
