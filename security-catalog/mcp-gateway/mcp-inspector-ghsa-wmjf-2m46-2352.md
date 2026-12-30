---
id: GHSA-wmjf-2m46-2352
project: MCP Inspector
category: mcp-gateway
published: 2026-10-21
severity: high
cvss: 7.5
affected: "@modelcontextprotocol/inspector >= 0.14.1, <= 1.0.2; @modelcontextprotocol/inspector-server >= 0.14.1, <= 1.0.2"
fixed: "@modelcontextprotocol/inspector 1.0.3; @modelcontextprotocol/inspector-server 1.0.3"
class: missing authentication (fail-open)
relevance: medium
summary: "The CVE-2025-49596 fix failed open when the Origin header was absent, restoring unauthenticated process launch."
---

# GHSA-wmjf-2m46-2352: Missing Authentication for Critical Function in @modelcontextprotocol/inspector

## What happened
The proxy only enforced its protections when an Origin header was present; requests without Origin, which non-browser clients and some browser requests send, could again launch MCP processes without the token.

## Relevance to nauth
Relevant to nauth's same_origin() in src/gateway/login.rs: it requires Sec-Fetch-Site or an exact Origin and returns false when both are absent, which is the correct fail-closed behavior. Keep it that way.

## References
- https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-wmjf-2m46-2352
