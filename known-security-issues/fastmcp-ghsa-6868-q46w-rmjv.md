---
id: GHSA-6868-q46w-rmjv
project: FastMCP
category: mcp-gateway
published: 2026-10-16
severity: medium
cvss: unknown
affected: fastmcp >= 3.4.3, < 3.4.8; fastmcp >= 4.0.0, < 4.0.11
fixed: fastmcp 3.4.8; fastmcp 4.0.11
class: DNS rebinding protection not applied
relevance: low
summary: "host_origin_protection was silently ignored on the SSE transport."
---

# GHSA-6868-q46w-rmjv: host_origin_protection is silently ignored on the SSE transport

## What happened
The middleware enforcing Host and Origin checks was installed for streamable HTTP but not for SSE, leaving SSE servers open to DNS rebinding despite the option being set.

## Relevance to nauth
nauth's Host check is in the central route() function, so it covers SSE and streaming alike. No action needed.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-6868-q46w-rmjv
