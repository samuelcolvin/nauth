---
id: GHSA-6r6j-r4gr-q3p6
project: kgateway
category: mcp-gateway
published: 2026-12-17
severity: high
cvss: 8.2
affected: github.com/kgateway-dev/kgateway/v2 >= 2.5.0, <= 2.5.2; github.com/kgateway-dev/kgateway/v2 >= 2.4.0, <= 2.4.8
fixed: github.com/kgateway-dev/kgateway/v2 2.5.3; github.com/kgateway-dev/kgateway/v2 2.4.9
class: policy bypass via HTTP trailers
relevance: medium
summary: "Transformations were skipped for requests and responses that ended with HTTP trailers."
---

# GHSA-6r6j-r4gr-q3p6: Rustformation: Transformation policy is skipped on requests and responses ended by HTTP trailers

## What happened
The filter applied its transform when a DATA frame carried end-of-stream; a message ending in trailers never delivered that frame, so the transformation, and any policy relying on it, was skipped.

## Relevance to nauth
nauth forwards bodies and trailers as a stream. Check that trailers are not forwarded in a way that lets a client inject headers nauth strips (for example a trailer named Nauth-Jwt-Assertion or X-Forwarded-For); Traefik had a related trailer bypass in 2026.

## References
- https://github.com/kgateway-dev/kgateway/security/advisories/GHSA-6r6j-r4gr-q3p6
