---
id: GHSA-gpgx-58w2-xwwf
project: FastMCP
category: mcp-oauth-jwt
published: 2026-10-16
severity: critical
cvss: unknown
affected: fastmcp >= 2.10.0, < 3.4.8; fastmcp >= 4.0.0a1, < 4.0.11
fixed: fastmcp 3.4.8; fastmcp 4.0.11
class: injection / code execution
relevance: low
summary: "Remote code execution in FastMCP client when parsing a server-supplied tool output schema"
---

# GHSA-gpgx-58w2-xwwf: Remote code execution in FastMCP client when parsing a server-supplied tool output schema

## What happened
The FastMCP advisory "Remote code execution in FastMCP client when parsing a server-supplied tool output schema" was published on 2026-10-16. An MCP server can supply a tool outputSchema whose self-reference title is evaluated as Python code when a FastMCP client parses a successful structured tool result. A client that calls a tool returning this crafted schema and result executes attacker code with the client process's privileges. In json_schema_type.py (v3.3.1 L464) the $ref: "#" branch passes the untrusted schema title straight to ForwardRef, which compiles it; Pydantic then evaluates it. Every other ForwardRef call in the file uses _sanitize_name — this branch is the only unsanitized one. Affected: fastmcp >= 2.10.0, < 3.4.8; fastmcp >= 4.0.0a1, < 4.0.11. Fixed: fastmcp 3.4.8; fastmcp 4.0.11.

## Relevance to nauth
Not on nauth's code paths. The nearest surface is templating: consent and error pages are rendered with minijinja (src/pages.rs), so confirm autoescape covers client-supplied values such as client_name.

## References
- https://github.com/advisories/GHSA-gpgx-58w2-xwwf
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-gpgx-58w2-xwwf
