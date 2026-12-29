---
id: GHSA-2mr9-588x-f57x
project: MCP Inspector
category: mcp-oauth-jwt
published: 2026-12-05
severity: medium
cvss: unknown
affected: "@modelcontextprotocol/inspector >= 2.0.0-rc.1, <= 2.17.0; @modelcontextprotocol/inspector >= 0.10.2, <= 1.0.7; @modelcontextprotocol/inspector-cli >= 0.10.2, <= 1.0.7"
fixed: "@modelcontextprotocol/inspector 2.18.0; @modelcontextprotocol/inspector 1.0.8; @modelcontextprotocol/inspector-cli 1.0.8"
class: injection / code execution
relevance: low
summary: "CLI and TUI print server-controlled C1 controls to the terminal"
---

# GHSA-2mr9-588x-f57x: CLI and TUI print server-controlled C1 controls to the terminal

## What happened
The MCP Inspector advisory "CLI and TUI print server-controlled C1 controls to the terminal" was published on 2026-12-05. Our code review of modelcontextprotocol/inspector at commit 2069a1a4d8c777360621f4c90c04017012bd5fae (tag 2.17.0, current main HEAD, ahead_by 0) found that the CLI and several TUI paths print server-controlled C1 control characters to the terminal. This is source review only; nothing was compiled or run. The Inspector writes tool names, descriptions, results, resource and prompt output, and other server text to the developer's terminal. Affected: @modelcontextprotocol/inspector >= 2.0.0-rc.1, <= 2.17.0; @modelcontextprotocol/inspector >= 0.10.2, <= 1.0.7; @modelcontextprotocol/inspector-cli >= 0.10.2, <= 1.0.7. Fixed: @modelcontextprotocol/inspector 2.18.0; @modelcontextprotocol/inspector 1.0.8; @modelcontextprotocol/inspector-cli 1.0.8.

## Relevance to nauth
Not on nauth's code paths. The nearest surface is templating: consent and error pages are rendered with minijinja (src/pages.rs), so confirm autoescape covers client-supplied values such as client_name.

## References
- https://github.com/advisories/GHSA-2mr9-588x-f57x
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-2mr9-588x-f57x
