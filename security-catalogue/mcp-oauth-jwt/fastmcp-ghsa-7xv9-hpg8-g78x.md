---
id: GHSA-7xv9-hpg8-g78x
project: FastMCP
category: mcp-oauth-jwt
published: 2026-12-15
severity: high
cvss: 7.6
affected: "@prefecthq/fastmcp-ts < 1.19.0"
fixed: "@prefecthq/fastmcp-ts 1.19.0"
class: injection / code execution
relevance: low
summary: "fastmcp-ts: generate_ui sandbox escape runs caller-supplied code in the host Node process"
---

# GHSA-7xv9-hpg8-g78x: fastmcp-ts: generate_ui sandbox escape runs caller-supplied code in the host Node process

## What happened
The FastMCP advisory "fastmcp-ts: generate_ui sandbox escape runs caller-supplied code in the host Node process" was published on 2026-12-15. The GenerativeUI provider in @prefecthq/fastmcp-ts registers a generate_ui tool that evaluates a component expression sent by the caller. It ran that expression with node:vm, which is not a security boundary: the component builders in scope were host functions, so an expression could reach the host's Function constructor through them and run arbitrary JavaScript in the server process. Affected: @prefecthq/fastmcp-ts < 1.19.0. Fixed: @prefecthq/fastmcp-ts 1.19.0.

## Relevance to nauth
Not on nauth's code paths. The nearest surface is templating: consent and error pages are rendered with minijinja (src/pages.rs), so confirm autoescape covers client-supplied values such as client_name.

## References
- https://github.com/advisories/GHSA-7xv9-hpg8-g78x
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-7xv9-hpg8-g78x
