---
id: GHSA-6x67-4w4w-9f3w
project: MCP Inspector
category: mcp-gateway
published: 2026-10-21
severity: critical
cvss: 9.6
affected: "@modelcontextprotocol/inspector >= 0.20.0, <= 1.0.2; @modelcontextprotocol/inspector-client >= 0.20.0, <= 1.0.2; @modelcontextprotocol/inspector-server >= 0.20.0, <= 1.0.2"
fixed: "@modelcontextprotocol/inspector 1.0.3; @modelcontextprotocol/inspector-client 1.0.3; @modelcontextprotocol/inspector-server 1.0.3"
class: sandbox escape / token theft
relevance: low
summary: "A remote MCP App could steal the Inspector proxy's auth token from its same-origin sandbox and run local commands."
---

# GHSA-6x67-4w4w-9f3w: Remote MCP App can steal proxy auth token and execute arbitrary local commands (RCE)

## What happened
MCP App content ran in a sandbox served from the proxy's own origin, so script in it could read the proxy session token and call the process-launch endpoint.

## Relevance to nauth
Client/developer-tool issue; nauth is the server side. nauth does not host third-party content on its origin; the application does. If the application serves user content on the same origin, it could call nauth's endpoints with the user's cookie; nauth's same-origin checks would not stop that. The consent page and its form also require a page load (`login::page_load`), which a script's fetch is not; known-security-issues.md lists what remains.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-6x67-4w4w-9f3w
