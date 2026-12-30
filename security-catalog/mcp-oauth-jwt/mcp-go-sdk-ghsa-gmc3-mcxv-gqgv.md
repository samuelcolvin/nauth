---
id: GHSA-gmc3-mcxv-gqgv
project: MCP Go SDK
category: mcp-oauth-jwt
published: 2026-12-08
severity: low
cvss: unknown
affected: github.com/modelcontextprotocol/go-sdk <1.9.0
fixed: github.com/modelcontextprotocol/go-sdk 1.9.0
class: credential leak on cross-origin redirect
relevance: medium
summary: "HTTP client transports and OAuth requests followed cross-origin redirects, forwarding headers and request bodies"
---

# GHSA-gmc3-mcxv-gqgv: HTTP client transports and OAuth requests followed cross-origin redirects, forwarding headers and request bodies

## What happened
The MCP Go SDK advisory "HTTP client transports and OAuth requests followed cross-origin redirects, forwarding headers and request bodies" was published on 2026-12-08. In github.com/modelcontextprotocol/go-sdk (v1.8.0 and earlier), the HTTP client transports and OAuth client flows use Go's default net/http redirect policy whenever the caller does not configure a custom CheckRedirect on the http.Client. Affected: github.com/modelcontextprotocol/go-sdk <1.9.0. Fixed: github.com/modelcontextprotocol/go-sdk 1.9.0.

## Relevance to nauth
nauth's outbound reqwest client is built with redirect::Policy::none() (src/tls.rs), and the upstream hyper client in src/gateway/proxy.rs does not follow redirects, so the provider client_secret sent in src/gateway/login.rs exchange and the GitHub bearer token cannot follow a redirect. Keep both settings.

## References
- https://github.com/advisories/GHSA-gmc3-mcxv-gqgv
- https://github.com/modelcontextprotocol/go-sdk/security/advisories/GHSA-gmc3-mcxv-gqgv
