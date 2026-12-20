---
id: GHSA-g3qv-ccc3-7v63
project: FastMCP
category: mcp-gateway
published: 2026-12-12
severity: high
cvss: unknown
affected: fastmcp >= 4.0.0, < 4.2.9; fastmcp-slim >= 4.0.0, < 4.2.9
fixed: fastmcp 4.2.9; fastmcp-slim 4.2.9
class: session state confusion
relevance: medium
summary: "Tokens without a sub claim shared principal-scoped session state."
---

# GHSA-g3qv-ccc3-7v63: Tokens without a subject shared principal-scoped session state

## What happened
Per-user state was keyed on (client_id, iss, sub). Identity providers that issue access tokens without sub gave every such user the same key, so users shared sessions and uploaded files.

## Relevance to nauth
nauth's JWT always carries sub: the user id, or the client id for client-credentials tokens (README). Upstreams keying on sub will not collide between users, but a person and a client-credentials client should never share an id space; check user ids and client ids cannot be equal.

## References
- https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-g3qv-ccc3-7v63
