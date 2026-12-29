---
id: GHSA-pm8r-w6jq-59hg
project: MCP Inspector
category: mcp-oauth-jwt
published: 2026-12-18
severity: low
cvss: 2.6
affected: "@modelcontextprotocol/inspector <= 2.19.0"
fixed: "@modelcontextprotocol/inspector 2.20.0"
class: injection / code execution
relevance: low
summary: "MCP Apps: ui/download-file approval executes after the view starts navigating away"
---

# GHSA-pm8r-w6jq-59hg: MCP Apps: ui/download-file approval executes after the view starts navigating away

## What happened
The MCP Inspector advisory "MCP Apps: ui/download-file approval executes after the view starts navigating away" was published on 2026-12-18. bridge.ondownloadfile in clients/web/src/components/elements/AppRenderer/createAppBridgeFactory.ts:485 uses a synchronous window.confirm modal to approve ui/download-file requests. If an MCP App initiates frame navigation while that dialog is open, the browser's native modal blocks execution of the host and same-site sandbox proxy, delaying the proxy's teardown signal (mcpInspectorSandbox: "departing"). Affected: @modelcontextprotocol/inspector <= 2.19.0. Fixed: @modelcontextprotocol/inspector 2.20.0.

## Relevance to nauth
Not on nauth's code paths. The nearest surface is templating: consent and error pages are rendered with minijinja (src/pages.rs), so confirm autoescape covers client-supplied values such as client_name.

## References
- https://github.com/advisories/GHSA-pm8r-w6jq-59hg
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-pm8r-w6jq-59hg
