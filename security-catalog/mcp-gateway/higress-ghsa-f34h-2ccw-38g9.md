---
id: GHSA-f34h-2ccw-38g9
project: Higress
category: mcp-gateway
published: 2026-11-06
severity: high
cvss: unknown
affected: ">= 2.0.0, <= 2.2.4"
fixed: "2.2.5"
class: auth bypass (HTTP/2 body detection)
relevance: medium
summary: "HTTP/2 requests carrying a body without Content-Length, Content-Type or Transfer-Encoding bypassed ext-auth body policy and HMAC digest checks."
---

# GHSA-f34h-2ccw-38g9: HTTP/2 bodies bypass Higress ext-auth body policy and HMAC digest validation

## What happened
Higress decided at header time whether a request had a body by looking at three headers. HTTP/2 can send DATA frames without any of them, so body-dependent checks were skipped while the body still reached the upstream.

## Relevance to nauth
nauth does not inspect bodies for authorization. The check_framing guard in src/server.rs handles HTTP/1 framing; note HTTP/2 bodies without Content-Length are normal and must simply be streamed.

## References
- https://github.com/higress-group/higress/security/advisories/GHSA-f34h-2ccw-38g9
