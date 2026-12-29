---
id: GHSA-wx89-4593-368g
project: kgateway
category: mcp-gateway
published: 2026-12-17
severity: high
cvss: 8.2
affected: github.com/kgateway-dev/kgateway/v2 >= 2.5.0, <= 2.5.2; github.com/kgateway-dev/kgateway/v2 >= 2.4.0, <= 2.4.8
fixed: github.com/kgateway-dev/kgateway/v2 2.5.3; github.com/kgateway-dev/kgateway/v2 2.4.9
class: auth bypass (mTLS not enforced)
relevance: low
summary: "Gateway-wide client certificate validation in a ListenerPolicy was never applied."
---

# GHSA-wx89-4593-368g: Gateway-wide ListenerPolicy client certificate validation is not enforced

## What happened
A ListenerPolicy requiring client certificates that targeted the whole Gateway never reached Envoy, so clients without certificates were accepted while the configuration looked correct.

## Relevance to nauth
nauth does not use client certificates. The broader lesson (configuration accepted but not enforced) applies to nauth's config validation in src/config.rs.

## References
- https://github.com/kgateway-dev/kgateway/security/advisories/GHSA-wx89-4593-368g
