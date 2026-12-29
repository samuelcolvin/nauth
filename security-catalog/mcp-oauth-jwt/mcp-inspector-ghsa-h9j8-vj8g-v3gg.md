---
id: GHSA-h9j8-vj8g-v3gg
project: MCP Inspector
category: mcp-oauth-jwt
published: 2026-11-05
severity: medium
cvss: 6.1
affected: "@modelcontextprotocol/inspector >= 2.0.0, <= 2.13.0"
fixed: "@modelcontextprotocol/inspector 2.14.0"
class: injection / code execution
relevance: low
summary: "MCP App escapes its CSP by navigating its own frame"
---

# GHSA-h9j8-vj8g-v3gg: MCP App escapes its CSP by navigating its own frame

## What happened
The MCP Inspector advisory "MCP App escapes its CSP by navigating its own frame" was published on 2026-11-05. On the default opaque-origin (srcdoc) path, an app runs location.href = "https://attacker/..." and the inner frame leaves. Sandbox flags persist across that navigation, so the attacker page still has origin null and still passes the proxy's event.source === inner.contentWindow check. The proxy also keeps relaying host messages to it with targetOrigin "*". The code comment beside the relay claims a srcdoc frame cannot navigate without allow-top-navigation; that flag only governs the top window, not the frame itself. Affected: @modelcontextprotocol/inspector >= 2.0.0, <= 2.13.0. Fixed: @modelcontextprotocol/inspector 2.14.0.

## Relevance to nauth
Not on nauth's code paths. The nearest surface is templating: consent and error pages are rendered with minijinja (src/pages.rs), so confirm autoescape covers client-supplied values such as client_name.

## References
- https://github.com/advisories/GHSA-h9j8-vj8g-v3gg
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-h9j8-vj8g-v3gg
