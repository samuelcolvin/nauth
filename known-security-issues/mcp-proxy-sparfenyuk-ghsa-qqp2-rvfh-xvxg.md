---
id: GHSA-qqp2-rvfh-xvxg
project: mcp-proxy (sparfenyuk)
category: mcp-gateway
published: 2026-11-02
severity: medium
cvss: unknown
affected: >=0.10.0,<0.13.3
fixed: 0.13.3
class: credential leak via redirect
relevance: low
summary: "Automatic cross-authority redirects carried operator-supplied credential headers to other hosts."
---

# GHSA-qqp2-rvfh-xvxg: Cross-authority redirects can disclose custom credentials and MCP request state with permitted older SDKs

## What happened
The client followed redirects while keeping custom headers at client scope, so a redirect from the configured server to another host sent it the operator's credentials and MCP request state.

## Relevance to nauth
nauth's outbound client disables redirects (src/tls.rs). No action needed.

## References
- https://github.com/sparfenyuk/mcp-proxy/security/advisories/GHSA-qqp2-rvfh-xvxg
