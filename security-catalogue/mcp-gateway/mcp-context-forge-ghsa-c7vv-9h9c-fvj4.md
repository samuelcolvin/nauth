---
id: GHSA-c7vv-9h9c-fvj4
project: IBM ContextForge MCP Gateway
category: mcp-gateway
published: 2026-08-25
severity: high
cvss: unknown
affected: "<v1.0.2"
fixed: v1.0.2
class: SSRF via redirects
relevance: low
summary: "SSRF checks ran at registration time, but outbound clients followed redirects to internal hosts when invoking tools, gateways and A2A agents."
---

# GHSA-c7vv-9h9c-fvj4: ContextForge SSRF protection bypass via outbound HTTP redirects (Tool/Gateway/A2A invocation paths)

## What happened
URLs were validated when resources were created, but the HTTP clients used later followed redirects by default, so a public URL could redirect the gateway to an internal or metadata address.

## Relevance to nauth
nauth's outbound client disables redirects (src/tls.rs uses redirect::Policy::none()). No action needed beyond keeping that setting.

## References
- https://github.com/IBM/mcp-context-forge/security/advisories/GHSA-c7vv-9h9c-fvj4
