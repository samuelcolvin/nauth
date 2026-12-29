---
id: GHSA-jqv4-p99g-86r2
project: FastMCP
category: mcp-oauth-jwt
published: 2026-12-15
severity: low
cvss: 3.1
affected: fastmcp >= 3.2.0, < 3.4.16; fastmcp >= 4.0.0a1, < 4.2.10; fastmcp-slim >= 3.3.0b1, < 3.4.16; fastmcp-slim >= 4.0.0a1, < 4.2.10
fixed: fastmcp 3.4.16; fastmcp 4.2.10; fastmcp-slim 3.4.16; fastmcp-slim 4.2.10
class: injection / code execution
relevance: low
summary: "fastmcp dev apps: AppBridge persists across iframe navigation, letting external pages call local MCP tools"
---

# GHSA-jqv4-p99g-86r2: fastmcp dev apps: AppBridge persists across iframe navigation, letting external pages call local MCP tools

## What happened
The FastMCP advisory "fastmcp dev apps: AppBridge persists across iframe navigation, letting external pages call local MCP tools" was published on 2026-12-15. In fastmcp dev apps (fastmcp_slim/fastmcp/cli/apps_dev.py:200-290), the /launch host page creates a single PostMessageTransport(iframe.contentWindow, iframe.contentWindow) wired to an authenticated /mcp AppBridge and never tears it down or restricts iframe navigation via frame-src CSP (fastmcp_slim/fastmcp/cli/apps_dev_security.py:121-141). Affected: fastmcp >= 3.2.0, < 3.4.16; fastmcp >= 4.0.0a1, < 4.2.10; fastmcp-slim >= 3.3.0b1, < 3.4.16; fastmcp-slim >= 4.0.0a1, < 4.2.10. Fixed: fastmcp 3.4.16; fastmcp 4.2.10; fastmcp-slim 3.4.16; fastmcp-slim 4.2.10.

## Relevance to nauth
Not on nauth's code paths. The nearest surface is templating: consent and error pages are rendered with minijinja (src/pages.rs), so confirm autoescape covers client-supplied values such as client_name.

## References
- https://github.com/advisories/GHSA-jqv4-p99g-86r2
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-jqv4-p99g-86r2
