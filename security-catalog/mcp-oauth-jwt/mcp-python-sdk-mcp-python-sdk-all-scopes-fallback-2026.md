---
id: mcp-python-sdk-all-scopes-fallback-2026
project: MCP Python SDK
category: mcp-oauth-jwt
published: 2026-10-28
severity: unknown
cvss: unknown
affected: "1.26.0, 1.30.0 and 2.3.0 were tested"
fixed: open on 2026-12-30
class: client asks for every advertised scope
relevance: high
summary: "When the MCP server names no scope, the SDK requests all of scopes_supported from the authorization server."
---

# mcp-python-sdk-all-scopes-fallback-2026: The client asks for every scope the authorization server lists

## What happened
The 2026-07-28 MCP specification tells a client to leave scope out when neither the 401 nor the resource metadata names one. The SDK instead requests every scope in the metadata of the authorization server. The person sees a broad consent screen and the client gets more than it needs, or sign-in fails because the server refuses one of the scopes. A later change deprecates the fallback, and issue 3781 stays open to remove it.

Mechanism: Authorization server metadata with scopes_supported, and resource metadata without it.

## Relevance to nauth
This stopped sign-in with nauth: its metadata listed `nauth:admin` and `nauth:links`, which it refuses. `oauth::authorization_server_metadata`, `oauth::protected_resource` and the challenge of `auth::unauthorized` now name no scope, and `nauths_scopes_are_not_shown` fails when any of the three does. Checked at commit 7229414, by adding a scope to each.

## References
- https://github.com/modelcontextprotocol/python-sdk/issues/3781
- https://github.com/modelcontextprotocol/python-sdk/pull/4077
- https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization
