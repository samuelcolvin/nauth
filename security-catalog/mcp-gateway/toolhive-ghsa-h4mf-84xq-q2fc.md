---
id: GHSA-h4mf-84xq-q2fc
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-09-08
severity: high
cvss: 8.1
affected: "< 0.47.0"
fixed: "0.47.0"
class: authorization bypass (path suffix)
relevance: high
summary: "Any POST to a path ending in /sse bypassed the authorization middleware on the transparent proxy."
---

# GHSA-h4mf-84xq-q2fc: any POST to a path ending in "/sse" bypasses the authz middleware on the transparent proxy, executing policy-denied MCP calls

## What happened
The proxy skipped authorization for paths ending in /sse to allow the SSE stream, but matched on suffix, so POSTs to /anything/sse reached the backend without policy.

## Relevance to nauth
Relevant: nauth's public-path and reserved-path matching must be exact. Check src/path.rs is_reserved and public path config use full-segment matching and cannot be fooled by suffixes or trailing slashes.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-h4mf-84xq-q2fc
