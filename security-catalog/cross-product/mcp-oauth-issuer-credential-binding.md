---
id: CVE-2026-104850, CVE-2026-115563
project: "MCP authorization: credential/issuer binding (MCP TypeScript and Python SDKs; MCP spec 2026-07-28 SEP-2468, SEP-2352)"
category: cross-product
published: 2026-10-06
severity: high
cvss: 7.5
affected: MCP TypeScript SDK 1.12.0 to < 1.31.0 and 2.0.0 to < 2.2.0; MCP Python SDK 1.9.1 to < 1.30.0 and 2.0.0a1 to < 2.2.0
fixed: TypeScript SDK 1.31.0, 2.2.0; Python SDK 1.30.0, 2.2.0; spec 2026-07-28
class: OAuth authorization-server mix-up / credential leakage
relevance: medium
summary: "A malicious MCP server could name its own authorization server in resource metadata and receive the client's refresh token, client secret, code or PKCE verifier; spec now requires iss validation and issuer-bound credentials"
---

# MCP clients sent OAuth credentials to an authorization server chosen by the MCP server

## What happened
The official MCP TypeScript SDK (CVE-2026-104850, 2026-10-06) and Python SDK (CVE-2026-115563, 2026-11-16) did not bind stored or pre-provisioned OAuth credentials to the authorization server that issued them. A malicious or compromised MCP server could advertise its own authorization server in its protected resource metadata (RFC 9728), and the client would send it the stored refresh token and client secret, or the authorization code, PKCE verifier or signed client assertion, without user interaction. The MCP 2026-07-28 specification responded with SEP-2468 (authorization servers should return `iss` per RFC 9207 and clients must validate it before redeeming a code) and SEP-2352 (credentials are bound to the issuer that minted them; clients re-register when a resource moves to another authorization server).

## Relevance to nauth
This is a client-side bug, but nauth is the authorization server and resource that MCP clients talk to, so nauth's metadata is what well-behaved clients will now check. nauth already advertises `authorization_response_iss_parameter_supported` and returns `iss` on success and error redirects (oauth.rs); verify that the protected resource metadata names exactly `site.origin` as the sole authorization server, that `issuer` in /.well-known metadata equals the `iss` sent, and that refresh tokens and codes are bound to client_id and `resource` (oauth.rs `resource_ok`) so a credential leaked to a malicious AS cannot be replayed elsewhere with a different client.

## References
- https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-6qxp-vccf-f47h
- https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-qx49-fqc8-xw99
- https://blog.modelcontextprotocol.io/posts/2026-07-28/
- https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2468
