---
id: GHSA-96cx-jxxx-xq9c
project: Envoy Gateway
category: proxy-webserver
published: 2026-12-16
severity: medium
cvss: 5.5
affected: ">= 0.5.0, < 1.9.5; >= 1.10.0, < 1.10.1"
fixed: 1.9.5, 1.10.1
class: missing mTLS client authentication
relevance: low
summary: "The global rate limit gRPC server never requested client certificates, so any workload that could reach it could call ShouldRateLimit"
---

# GHSA-96cx-jxxx-xq9c: Rate limit gRPC server does not require client certificates, allowing unauthenticated ShouldRateLimit calls

## What happened
Envoy Gateway meant to protect the connection between Envoy and the global rate limit service with mutual TLS, but the rate limit server it deployed was configured without requiring or verifying client certificates. Any workload able to reach the rate limit Service could call ShouldRateLimit without credentials.

## Relevance to nauth
Deployment configuration of a Kubernetes sidecar service; nauth has no such service. Low relevance.

## References
- https://github.com/envoyproxy/gateway/security/advisories/GHSA-96cx-jxxx-xq9c
