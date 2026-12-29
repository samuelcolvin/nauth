---
id: GHSA-6977-jcvm-w66h
project: MCP Inspector
category: mcp-oauth-jwt
published: 2026-12-11
severity: medium
cvss: 5.4
affected: "@modelcontextprotocol/inspector <= 2.18.0"
fixed: "@modelcontextprotocol/inspector 2.19.0"
class: injection / code execution
relevance: low
summary: "Untrusted MCP App Sandboxed Views Can Execute Privileged visibility: ['model'] Server Tools via Missing visibility & hostCapabilities Enforcement in createAppBridgeFactory / AppBridge"
---

# GHSA-6977-jcvm-w66h: Untrusted MCP App Sandboxed Views Can Execute Privileged visibility: ['model'] Server Tools via Missing visibility & hostCapabilities Enforcement in createAppBridgeFactory / AppBridge

## What happened
The MCP Inspector advisory "Untrusted MCP App Sandboxed Views Can Execute Privileged visibility: ['model'] Server Tools via Missing visibility & hostCapabilities Enforcement in createAppBridgeFactory / AppBridge" was published on 2026-12-11. In the MCP Apps security model, an untrusted or third-party MCP App View runs inside an isolated double-iframe sandbox (sandbox="allow-scripts" + restrictive CSP in sandbox-csp.ts) and communicates with the privileged Host exclusively via JSON-RPC over postMessage. An MCP server can expose both unprivileged UI helper tools (visibility: ["app"]) and privileged / state-mutating agent tools marked visibility: ["model"] (*"Tool visible to model but not callable by UI"*, ext-apps/src/server/index.ts:202-221). Affected: @modelcontextprotocol/inspector <= 2.18.0. Fixed: @modelcontextprotocol/inspector 2.19.0.

## Relevance to nauth
Not on nauth's code paths. The nearest surface is templating: consent and error pages are rendered with minijinja (src/pages.rs), so confirm autoescape covers client-supplied values such as client_name.

## References
- https://github.com/advisories/GHSA-6977-jcvm-w66h
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-6977-jcvm-w66h
