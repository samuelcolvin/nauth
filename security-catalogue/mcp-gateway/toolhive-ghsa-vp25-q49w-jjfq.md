---
id: GHSA-vp25-q49w-jjfq
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-08
severity: medium
cvss: unknown
affected: "<= 0.77.0"
fixed: "0.78.0"
class: SSRF guard bypass
relevance: low
summary: "A remote server's own DNS records could switch off the private-IP guard."
---

# GHSA-vp25-q49w-jjfq: Remote server's DNS records disable the private-IP guard

## What happened
The guard looked at resolved addresses of the configured host, which its owner controls, and the result could disable protections meant for other hosts.

## Relevance to nauth
Not applicable to nauth.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-vp25-q49w-jjfq
