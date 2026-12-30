---
id: GHSA-qqp2-rvfh-xvxg
project: mcp-proxy (sparfenyuk)
category: mcp-gateway
published: 2026-11-02
severity: medium
cvss: unknown
affected: mcp-proxy >=0.10.0,<0.13.3
fixed: mcp-proxy 0.13.3
class: credential leak on cross-origin redirect
relevance: medium
summary: "Cross-authority redirects can disclose custom credentials and MCP request state with permitted older SDKs"
---

# GHSA-qqp2-rvfh-xvxg: Cross-authority redirects can disclose custom credentials and MCP request state with permitted older SDKs

## What happened
The mcp-proxy (sparfenyuk) advisory "Cross-authority redirects can disclose custom credentials and MCP request state with permitted older SDKs" was published on 2026-11-02. The custom HTTP client enabled automatic redirects while keeping operator-supplied headers at client scope. With permitted MCP SDK 1.27.1, actual SSE and Streamable HTTP client paths followed cross-authority redirects carrying custom credential headers. An initialized 307/308 tool-call request could also retain its body and MCP session header. Exploitation requires influence over the upstream redirect response or destination. Synthetic custom-key disclosure was reproduced through actual application client entrypoints and an initialized tool session. Affected: mcp-proxy >=0.10.0,<0.13.3. Fixed: mcp-proxy 0.13.3.

## Relevance to nauth
nauth's outbound reqwest client is built with redirect::Policy::none() (src/tls.rs), and the upstream hyper client in src/gateway/proxy.rs does not follow redirects, so the provider client_secret sent in src/gateway/login.rs exchange and the GitHub bearer token cannot follow a redirect. Keep both settings.

## References
- https://github.com/advisories/GHSA-qqp2-rvfh-xvxg
- https://github.com/sparfenyuk/mcp-proxy/security/advisories/GHSA-qqp2-rvfh-xvxg
