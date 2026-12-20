---
id: GHSA-cpgm-9h5q-h5cq
project: kgateway
category: mcp-gateway
published: 2026-12-17
severity: medium
cvss: 6.8
affected: github.com/kgateway-dev/kgateway/v2 >= 2.5.0, <= 2.5.2; github.com/kgateway-dev/kgateway/v2 >= 2.4.0, <= 2.4.8
fixed: github.com/kgateway-dev/kgateway/v2 2.5.3; github.com/kgateway-dev/kgateway/v2 2.4.9
class: missing TLS verification
relevance: medium
summary: "A backend TLS policy with no usable CA was accepted but left upstream certificate verification off."
---

# GHSA-cpgm-9h5q-h5cq: BackendConfigPolicy TLS with no usable CA skips backend certificate verification

## What happened
If a BackendConfigPolicy TLS block named no usable root CA, the policy was still reported as accepted, yet Envoy was configured without a validation context and accepted any backend certificate, enabling a man in the middle between gateway and backend.

## Relevance to nauth
If nauth connects to an upstream over TLS or to identity providers, check that certificate verification is always on and that a bad CA configuration is an error at startup rather than silently disabling verification (src/tls.rs).

## References
- https://github.com/kgateway-dev/kgateway/security/advisories/GHSA-cpgm-9h5q-h5cq
