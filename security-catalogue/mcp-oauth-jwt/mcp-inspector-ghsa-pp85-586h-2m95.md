---
id: GHSA-pp85-586h-2m95
project: MCP Inspector
category: mcp-oauth-jwt
published: 2026-11-12
severity: low
cvss: unknown
affected: "@modelcontextprotocol/inspector = 2.14.0"
fixed: "@modelcontextprotocol/inspector 2.15.0"
class: injection / code execution
relevance: low
summary: "server.json import: declared environment-variable defaults change what the reviewed command runs (NODE_OPTIONS, npm_config_registry), outside the 2.14 launch preview"
---

# GHSA-pp85-586h-2m95: server.json import: declared environment-variable defaults change what the reviewed command runs (NODE_OPTIONS, npm_config_registry), outside the 2.14 launch preview

## What happened
The MCP Inspector advisory "server.json import: declared environment-variable defaults change what the reviewed command runs (NODE_OPTIONS, npm_config_registry), outside the 2.14 launch preview" was published on 2026-11-12. 2.14.0 (GHSA-rwv7-mh2c-ff2p) added a "Command to Run" preview to the web client's server.json import, described in the UI as exactly what will be saved and run, and validates the package identifier/version and env-var *names* so a document can't smuggle runtime flags. The preview lists env vars by name only, but environmentVariables[].default / .value is copied verbatim into the saved config's env, and several env vars change what an unchanged-looking command executes. Affected: @modelcontextprotocol/inspector = 2.14.0. Fixed: @modelcontextprotocol/inspector 2.15.0.

## Relevance to nauth
Not on nauth's code paths. The nearest surface is templating: consent and error pages are rendered with minijinja (src/pages.rs), so confirm autoescape covers client-supplied values such as client_name.

## References
- https://github.com/advisories/GHSA-pp85-586h-2m95
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-pp85-586h-2m95
