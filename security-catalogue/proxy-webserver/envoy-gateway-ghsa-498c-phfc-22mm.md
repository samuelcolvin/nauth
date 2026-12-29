---
id: GHSA-498c-phfc-22mm
project: Envoy Gateway
category: proxy-webserver
published: 2026-12-16
severity: medium
cvss: 5.3
affected: ">= 1.4.0, < 1.9.5; >= 1.10.0, < 1.10.1"
fixed: 1.9.5, 1.10.1
class: authentication (missing namespace check)
relevance: low
summary: "The xDS TokenReview check matched the pod name but not the pod namespace or service account namespace, allowing cross-namespace control-plane impersonation"
---

# GHSA-498c-phfc-22mm: TokenReview omits namespace validation

## What happened
Envoy Gateway's tokenreview.go checked that a token was authenticated and that the pod name matched the requested node ID, but did not check the pod-namespace claim or that the service account came from the namespace the controller manages. A pod in another namespace with a matching name could impersonate a proxy if network routing allowed it.

## Relevance to nauth
Kubernetes control-plane authentication; nauth has no analogue. Low relevance.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-498c-phfc-22mm
