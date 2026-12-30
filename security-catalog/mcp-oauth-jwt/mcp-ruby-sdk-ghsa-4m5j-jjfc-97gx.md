---
id: GHSA-4m5j-jjfc-97gx
project: MCP Ruby SDK
category: mcp-oauth-jwt
published: 2026-08-15
severity: medium
cvss: unknown
affected: mcp <= 1.1.0
fixed: mcp 1.2.0
class: MCP client OAuth discovery trust
relevance: low
summary: "OAuth discovery security check allows SSRF to private hosts over HTTPS"
---

# GHSA-4m5j-jjfc-97gx: OAuth discovery security check allows SSRF to private hosts over HTTPS

## What happened
The MCP Ruby SDK advisory "OAuth discovery security check allows SSRF to private hosts over HTTPS" was published on 2026-08-15. The OAuth client validates the server-controlled resource_metadata URL before fetching it, but the check only requires HTTPS. It does not block private, link-local, or cloud-metadata addresses. A server can return 401 WWW-Authenticate: Bearer resource_metadata="https://169.254.169.254/..." or an internal HTTPS URL, and the client issues a GET to it during discovery. This is a server-side request forgery against internal HTTPS services and cloud metadata endpoints from the client's network position. Affected: mcp <= 1.1.0. Fixed: mcp 1.2.0.

## Relevance to nauth
This is a client-side flaw; nauth is the authorization server and protected resource, not an MCP client. What matters on nauth's side is that its metadata (src/gateway/oauth.rs protected_resource and authorization_server_metadata) names exactly the site origin as resource and issuer, so clients that do validate can bind to it.

## References
- https://github.com/advisories/GHSA-4m5j-jjfc-97gx
- https://github.com/modelcontextprotocol/ruby-sdk/security/advisories/GHSA-4m5j-jjfc-97gx
