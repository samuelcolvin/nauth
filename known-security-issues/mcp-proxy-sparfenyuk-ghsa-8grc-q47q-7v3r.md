---
id: GHSA-8grc-q47q-7v3r
project: mcp-proxy (sparfenyuk)
category: mcp-gateway
published: 2026-11-02
severity: high
cvss: 8
affected: >=0.3.0,<0.13.3
fixed: 0.13.3
class: DNS rebinding
relevance: low
summary: "HTTP server mode did not validate Host and Origin, so web pages could reach a local proxy through DNS rebinding."
---

# GHSA-8grc-q47q-7v3r: Missing Host/Origin validation permits browser-mediated access to HTTP-exposed MCP tools

## What happened
mcp-proxy exposes a stdio MCP server over SSE and Streamable HTTP. Without Host or Origin checks, a malicious page could rebind its domain to 127.0.0.1 and drive the local proxy's tools from the victim's browser.

## Relevance to nauth
nauth rejects any request whose Host or :authority is not site.host (src/server.rs), which defeats DNS rebinding. Keep that check before routing, including for the loopback JWKS exception, which is GET-only.

## References
- https://github.com/sparfenyuk/mcp-proxy/security/advisories/GHSA-8grc-q47q-7v3r
