---
id: GHSA-9pr7-4gvr-27wm
project: kgateway
category: mcp-gateway
published: 2026-12-17
severity: high
cvss: 8.1
affected: github.com/kgateway-dev/kgateway/v2 >= 2.5.0, <= 2.5.2; github.com/kgateway-dev/kgateway/v2 >= 2.4.0, <= 2.4.8
fixed: github.com/kgateway-dev/kgateway/v2 2.5.3; github.com/kgateway-dev/kgateway/v2 2.4.9
class: virtual host confusion
relevance: low
summary: "Routes of a broader HTTPS listener could serve the hostname of a more specific listener on the same port."
---

# GHSA-9pr7-4gvr-27wm: Another listener's routes can serve the hostname of a more specific HTTPS or TLS listener on the same port

## What happened
With overlapping listener hostnames on one port (for example a wildcard and admin.example.com), the wildcard listener's routes could answer requests for the specific hostname, bypassing policies attached to the specific listener.

## Relevance to nauth
nauth serves one site and rejects requests whose Host or :authority is not site.host (src/server.rs route). Low relevance; keep the exact host match.

## References
- https://github.com/kgateway-dev/kgateway/security/advisories/GHSA-9pr7-4gvr-27wm
