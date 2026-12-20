---
id: GHSA-cg3c-5x66-h9cc
project: FastMCP
category: mcp-oauth-jwt
published: 2026-10-18
severity: high
cvss: 7.5
affected: fastmcp >= 3.1.0, < 3.4.9; fastmcp >= 4.0.0a1, < 4.1.1; fastmcp-slim >= 4.0.0a1, < 4.1.1
fixed: fastmcp 3.4.9; fastmcp 4.1.1; fastmcp-slim 4.1.1
class: resource exhaustion / DoS
relevance: medium
summary: "Attacker-controlled regex in RegexSearchTransform can block a FastMCP worker"
---

# GHSA-cg3c-5x66-h9cc: Attacker-controlled regex in RegexSearchTransform can block a FastMCP worker

## What happened
The FastMCP advisory "Attacker-controlled regex in RegexSearchTransform can block a FastMCP worker" was published on 2026-10-18. When RegexSearchTransform is enabled, FastMCP exposes a generated search_tools MCP tool whose pattern argument is fully controlled by the caller. FastMCP compiles that value with Python's backtracking re engine and evaluates it synchronously on the worker's event-loop thread, without a match timeout or complexity bound. A caller can therefore submit a valid but pathological regular expression and prevent the affected worker from processing other work until matching finishes or the process is externally terminated. Affected: fastmcp >= 3.1.0, < 3.4.9; fastmcp >= 4.0.0a1, < 4.1.1; fastmcp-slim >= 4.0.0a1, < 4.1.1. Fixed: fastmcp 3.4.9; fastmcp 4.1.1; fastmcp-slim 4.1.1.

## Relevance to nauth
nauth's OAuth endpoints buffer bodies with axum's Bytes extractor (2 MB default limit), and src/server.rs caps header bytes and concurrent requests; the proxy path streams. Check that every buffering route has a body limit and that rate limits (src/oauth.rs register/token) cover unauthenticated work.

## References
- https://github.com/advisories/GHSA-cg3c-5x66-h9cc
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-cg3c-5x66-h9cc
