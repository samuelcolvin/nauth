---
id: GHSA-v2hc-926m-x3hr
project: MCP Inspector
category: mcp-oauth-jwt
published: 2026-12-05
severity: medium
cvss: 4.7
affected: "@modelcontextprotocol/inspector >= 0.20.0, <= 1.0.7; @modelcontextprotocol/inspector-server >= 0.20.0, <= 1.0.7"
fixed: "@modelcontextprotocol/inspector 1.0.8; @modelcontextprotocol/inspector-server 1.0.8"
class: injection / code execution
relevance: low
summary: "[v1] MCP App can navigate its sandbox frame to an attacker origin; the proxy keeps relaying host tool output"
---

# GHSA-v2hc-926m-x3hr: [v1] MCP App can navigate its sandbox frame to an attacker origin; the proxy keeps relaying host tool output

## What happened
The MCP Inspector advisory "[v1] MCP App can navigate its sandbox frame to an attacker origin; the proxy keeps relaying host tool output" was published on 2026-12-05. The v1 sandbox proxy (server/static/sandbox_proxy.html) writes app HTML into an inner iframe with sandbox="allow-scripts allow-same-origin allow-forms" and no navigation guard. A sandboxed frame can always navigate itself, and v1 has no load counter, no navigatedAway flag, and no frame-src CSP on the proxy document. After an MCP App navigates its frame to an attacker origin, the proxy's host-to-inner relay keeps calling inner.contentWindow.postMessage(data, "*") without checking whether the frame has changed. Affected: @modelcontextprotocol/inspector >= 0.20.0, <= 1.0.7; @modelcontextprotocol/inspector-server >= 0.20.0, <= 1.0.7. Fixed: @modelcontextprotocol/inspector 1.0.8; @modelcontextprotocol/inspector-server 1.0.8.

## Relevance to nauth
Not on nauth's code paths. The nearest surface is templating: consent and error pages are rendered with minijinja (src/pages.rs), so confirm autoescape covers client-supplied values such as client_name.

## References
- https://github.com/advisories/GHSA-v2hc-926m-x3hr
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-v2hc-926m-x3hr
