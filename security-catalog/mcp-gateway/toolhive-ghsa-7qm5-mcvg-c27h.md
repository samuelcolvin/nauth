---
id: GHSA-7qm5-mcvg-c27h
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-11-04
severity: medium
cvss: 4.2
affected: ">= 0.0.40, < 0.62.0"
fixed: "0.62.0"
class: hop-by-hop header abuse
relevance: high
summary: "A client Connection header could make the proxy drop tokens and headers ToolHive injected."
---

# GHSA-7qm5-mcvg-c27h: Client Connection header removes tokens and headers that ToolHive injects

## What happened
Headers listed in Connection are hop-by-hop and removed by Go's reverse proxy. ToolHive added the upstream bearer token and other headers before that step, so a client naming them in Connection got them stripped, removing authentication or policy headers.

## Relevance to nauth
Directly relevant: nauth's to_upstream (src/headers.rs) runs remove_hop_by_hop, including Connection-named headers, before it inserts X-Forwarded-*, Nauth-Jwt-Assertion and traceparent, so a client cannot strip them. Keep a test that Connection: nauth-jwt-assertion does not remove the JWT, and that hyper does not apply Connection again after nauth.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-7qm5-mcvg-c27h
