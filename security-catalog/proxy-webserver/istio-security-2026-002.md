---
id: ISTIO-SECURITY-2026-002 (no CVE)
project: Istio
category: proxy-webserver
published: 2026-03-21
severity: medium
cvss: 5.9
affected: all releases since the mesh gateway option was added to VirtualService
fixed: none (documented as expected behaviour; migrate to Gateway API or harden)
class: traffic interception (multi-tenant config)
relevance: low
summary: "A user with VirtualService permission in one namespace can claim arbitrary hostnames on the mesh gateway and intercept, redirect or drop other services' traffic"
---

# ISTIO-SECURITY-2026-002: Man-in-the-middle attack through VirtualService

## What happened
With the mesh gateway, a user allowed to create a VirtualService in one namespace can set arbitrary hostnames and so intercept, redirect or drop traffic between mesh services and to external services. AuthorizationPolicy and mTLS on the destination still apply. Istio treats this as expected behaviour and recommends Gateway API or extra hardening in namespace-based multi-tenant meshes, so there is no patch.

## Relevance to nauth
Multi-tenant service-mesh configuration; nauth has a single configured site and upstream (src/config.rs), so nothing comparable. Low relevance.

## References
- https://istio.io/latest/news/security/istio-security-2026-002/
