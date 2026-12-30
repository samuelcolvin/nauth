---
id: GHSA-x863-g495-4cjc
project: "MCP C# SDK"
category: mcp-oauth-jwt
published: 2026-11-03
severity: high
cvss: 7.5
affected: ModelContextProtocol.AspNetCore >= 0.1.0-preview.9, < 1.4.2; ModelContextProtocol.AspNetCore >= 2.0.0-preview.1, < 2.3.1
fixed: ModelContextProtocol.AspNetCore 1.4.2; ModelContextProtocol.AspNetCore 2.3.1
class: session / principal binding
relevance: medium
summary: "Missing user ID claims collapse authenticated principals and allow MCP session hijacking"
---

# GHSA-x863-g495-4cjc: Missing user ID claims collapse authenticated principals and allow MCP session hijacking

## What happened
The MCP C# SDK advisory "Missing user ID claims collapse authenticated principals and allow MCP session hijacking" was published on 2026-11-03. The ASP.NET Core transport in the MCP C# SDK automatically binds a stateful MCP session to the authenticated user that initialized it. However, the binding extracts only ClaimTypes.NameIdentifier, sub, or ClaimTypes.Upn. An authenticated ClaimsPrincipal that lacks all three claims is represented by null, exactly like an unauthenticated principal. When a later independently authenticated user also lacks those claims, StreamableHttpSession.HasSameUserId() compares null == null and authorizes access to the first user's session. Affected: ModelContextProtocol.AspNetCore >= 0.1.0-preview.9, < 1.4.2; ModelContextProtocol.AspNetCore >= 2.0.0-preview.1, < 2.3.1. Fixed: ModelContextProtocol.AspNetCore 1.4.2; ModelContextProtocol.AspNetCore 2.3.1.

## Relevance to nauth
nauth binds sessions to users through the __Host-nauth cookie and per-token records in src/store.rs. Check that no per-request state (for example pooled upstream connections in src/gateway/proxy.rs) can mix two users, and that client_credentials tokens with no user never share user-scoped state.

## References
- https://github.com/advisories/GHSA-x863-g495-4cjc
- https://github.com/modelcontextprotocol/csharp-sdk/security/advisories/GHSA-x863-g495-4cjc
