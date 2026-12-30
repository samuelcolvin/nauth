---
id: GHSA-4fjp-h2h7-87cv
project: kgateway
category: mcp-gateway
published: 2026-12-17
severity: high
cvss: 8.9
affected: github.com/kgateway-dev/kgateway/v2 >= 2.5.0, <= 2.5.2; github.com/kgateway-dev/kgateway/v2 >= 2.4.0, <= 2.4.8
fixed: github.com/kgateway-dev/kgateway/v2 2.5.3; github.com/kgateway-dev/kgateway/v2 2.4.9
class: policy bypass in streaming body handling
relevance: medium
summary: "The body transformation filter passed the final HTTP/2 DATA frame through untransformed."
---

# GHSA-4fjp-h2h7-87cv: Rustformation: forwards the final HTTP/2 DATA frame untransformed, bypassing route policies

## What happened
When a policy replaced a request or response body, the filter rewrote only the buffered part and forwarded the last DATA frame as-is, letting clients or upstreams smuggle original content past the transformation.

## Relevance to nauth
nauth streams bodies without transformation, so this exact bug cannot occur; any future body inspection in src/gateway/proxy.rs must handle the end-of-stream frame and trailers.

## References
- https://github.com/kgateway-dev/kgateway/security/advisories/GHSA-4fjp-h2h7-87cv
