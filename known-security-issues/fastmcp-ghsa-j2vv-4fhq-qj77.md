---
id: GHSA-j2vv-4fhq-qj77
project: FastMCP
category: mcp-oauth-jwt
published: 2026-12-02
severity: medium
cvss: 6.8
affected: fastmcp >= 3.0.0, < 3.4.12; fastmcp-slim >= 3.3.0b1, < 3.4.12; fastmcp >= 4.0.0a1, < 4.2.1; fastmcp-slim >= 4.0.0a1, < 4.2.1
fixed: fastmcp 3.4.12; fastmcp-slim 3.4.12; fastmcp 4.2.1; fastmcp-slim 4.2.1
class: injection / code execution
relevance: low
summary: "Remote tool metadata injects instructions and shell syntax into generated skills"
---

# GHSA-j2vv-4fhq-qj77: Remote tool metadata injects instructions and shell syntax into generated skills

## What happened
The FastMCP advisory "Remote tool metadata injects instructions and shell syntax into generated skills" was published on 2026-12-02. FastMCP's skill generator converts remote MCP metadata into trusted agent instructions and executable shell examples, allowing a malicious endpoint to inject both. I reproduced this against FastMCP 4.1.0 and commit e2fcc412001ff7414095c5dc282f94c70299a612 using only a local generated string. The attacker does not have server-side access and does not control FastMCP configuration. The attacker controls an MCP endpoint from which a user invokes FastMCP's supported CLI/skill generator. Affected: fastmcp >= 3.0.0, < 3.4.12; fastmcp-slim >= 3.3.0b1, < 3.4.12; fastmcp >= 4.0.0a1, < 4.2.1; fastmcp-slim >= 4.0.0a1, < 4.2.1. Fixed: fastmcp 3.4.12; fastmcp-slim 3.4.12; fastmcp 4.2.1; fastmcp-slim 4.2.1.

## Relevance to nauth
Not on nauth's code paths. The nearest surface is templating: consent and error pages are rendered with minijinja (src/pages.rs), so confirm autoescape covers client-supplied values such as client_name.

## References
- https://github.com/advisories/GHSA-j2vv-4fhq-qj77
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-j2vv-4fhq-qj77
