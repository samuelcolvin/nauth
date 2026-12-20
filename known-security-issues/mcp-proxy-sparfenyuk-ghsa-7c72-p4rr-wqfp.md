---
id: GHSA-7c72-p4rr-wqfp
project: mcp-proxy (sparfenyuk)
category: mcp-gateway
published: 2026-11-02
severity: high
cvss: 7.5
affected: >=0.13.2,<0.13.3
fixed: 0.13.3
class: denial of service (unbounded body)
relevance: low
summary: "Permitted older MCP SDK versions buffered request bodies with no size limit."
---

# GHSA-7c72-p4rr-wqfp: Permitted older MCP SDK versions lack HTTP request-body limits

## What happened
The dependency range allowed an SDK version whose HTTP handlers read whole POST bodies into memory, so a reachable proxy could be exhausted with large requests.

## Relevance to nauth
nauth streams proxied bodies; check its own endpoints have body limits (see the Envoy AI Gateway GHSA-43xg note).

## References
- https://github.com/sparfenyuk/mcp-proxy/security/advisories/GHSA-7c72-p4rr-wqfp
