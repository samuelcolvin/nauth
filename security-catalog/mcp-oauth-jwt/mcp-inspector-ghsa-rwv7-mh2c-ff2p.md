---
id: GHSA-rwv7-mh2c-ff2p
project: MCP Inspector
category: mcp-oauth-jwt
published: 2026-11-05
severity: medium
cvss: unknown
affected: "@modelcontextprotocol/inspector >= 2.0.0, <= 2.13.0"
fixed: "@modelcontextprotocol/inspector 2.14.0"
class: injection / code execution
relevance: low
summary: "Unvalidated runtimeArguments and identifier in server.json import & unvalidated URL scheme in web ElicitationUrlModalBody"
---

# GHSA-rwv7-mh2c-ff2p: Unvalidated runtimeArguments and identifier in server.json import & unvalidated URL scheme in web ElicitationUrlModalBody

## What happened
The MCP Inspector advisory "Unvalidated runtimeArguments and identifier in server.json import & unvalidated URL scheme in web ElicitationUrlModalBody" was published on 2026-11-05. Two input-validation weaknesses were identified in @modelcontextprotocol/inspector (v2.12.0): 1. Unvalidated runtimeArguments, identifier, and environmentVariables in MCP Registry server.json Import (core/mcp/import/serverJson.ts) Combined with UI Command Concealment (ImportServerJsonPanel.tsx): Affected: @modelcontextprotocol/inspector >= 2.0.0, <= 2.13.0. Fixed: @modelcontextprotocol/inspector 2.14.0.

## Relevance to nauth
Not on nauth's code paths. The nearest surface is templating: consent and error pages are rendered with minijinja (src/pages.rs), so confirm autoescape covers client-supplied values such as client_name.

## References
- https://github.com/advisories/GHSA-rwv7-mh2c-ff2p
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-rwv7-mh2c-ff2p
