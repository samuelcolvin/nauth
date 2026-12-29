---
id: GHSA-pvjw-x88g-5xqw
project: Envoy Gateway
category: proxy-webserver
published: 2026-09-03
severity: medium
cvss: 6.5
affected: "< 1.8.4, < 1.9.1"
fixed: 1.8.4, 1.9.1
class: DoS (nil dereference)
relevance: low
summary: "An HTTPRouteFilter credential injector header value that passed admission but failed protobuf validation caused a nil dereference, freezing config for a shared Gateway"
---

# GHSA-pvjw-x88g-5xqw: HTTPRouteFilter credential injector nil dereference enables cross-tenant control-plane denial-of-service on shared Gateway

## What happened
A credential injector HTTPRouteFilter with a header value that passed Kubernetes admission but failed protobuf validation caused a nil pointer dereference in the xDS cluster translator. The panic was recovered, but translation for that Gateway aborted on every reconcile, freezing updates for all routes on it.

## Relevance to nauth
Kubernetes control-plane issue; nauth has no analogue. Low relevance.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-pvjw-x88g-5xqw
