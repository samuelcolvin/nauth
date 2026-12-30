---
id: GHSA-8grc-q47q-7v3r
project: mcp-proxy (sparfenyuk)
category: mcp-gateway
published: 2026-11-02
severity: high
cvss: 8
affected: mcp-proxy >=0.3.0,<0.13.3
fixed: mcp-proxy 0.13.3
class: DNS rebinding / Origin validation
relevance: medium
summary: "Missing Host/Origin validation permits browser-mediated access to HTTP-exposed MCP tools"
---

# GHSA-8grc-q47q-7v3r: Missing Host/Origin validation permits browser-mediated access to HTTP-exposed MCP tools

## What happened
The mcp-proxy (sparfenyuk) advisory "Missing Host/Origin validation permits browser-mediated access to HTTP-exposed MCP tools" was published on 2026-11-02. HTTP server mode did not validate the incoming Host and Origin before exposing the configured stdio backend through SSE/messages and Streamable HTTP. A malicious web page may reach a local proxy through DNS rebinding, subject to browser private/local-network restrictions and other attack preconditions. This can permit invocation of the tools that the operator configured. Impact depends on those tools; unrestricted file access or code execution is not an inherent capability of every deployment. Affected: mcp-proxy >=0.3.0,<0.13.3. Fixed: mcp-proxy 0.13.3.

## Relevance to nauth
nauth is a public reverse proxy, not a localhost server, but it routes on the requested authority (src/server.rs requested_host) and guards cookie-authenticated POSTs with src/gateway/login.rs same_origin (Sec-Fetch-Site, else Origin). Check that every state-changing endpoint (consent decide, logout, admin) goes through same_origin and that an unknown Host is refused rather than served.

## References
- https://github.com/advisories/GHSA-8grc-q47q-7v3r
- https://github.com/sparfenyuk/mcp-proxy/security/advisories/GHSA-8grc-q47q-7v3r
