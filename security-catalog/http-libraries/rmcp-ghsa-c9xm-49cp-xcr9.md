---
id: GHSA-c9xm-49cp-xcr9
project: rmcp
category: http-libraries
published: 2026-10-02
severity: medium
cvss: unknown
affected: "<2.0.0"
fixed: "2.0.0"
class: authentication / authorization bypass
relevance: medium
summary: "rmcp: rmcp OAuth client fetches server-controlled resource_metadata URLs; fixed in 2.0.0"
---

# GHSA-c9xm-49cp-xcr9: rmcp OAuth client fetches server-controlled resource_metadata URLs

## What happened
The rmcp crate was found to have this flaw: rmcp OAuth client fetches server-controlled resource_metadata URLs. Affected versions: <2.0.0; fixed in 2.0.0. Flaws of this kind can let an attacker skip an authentication or authorization step, or leak credentials to the wrong party.

## Relevance to nauth
rmcp is the Rust MCP SDK. nauth does not depend on it, but nauth implements MCP authorization (OAuth 2.1 protected-resource metadata, bearer tokens) in front of MCP servers, so rmcp bugs in OAuth discovery, redirects, DNS rebinding and Streamable HTTP sessions are directly comparable to nauth's own code paths.

## References
- https://github.com/advisories/GHSA-c9xm-49cp-xcr9
- https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-c9xm-49cp-xcr9
- https://github.com/modelcontextprotocol/rust-sdk/pull/935
- https://github.com/modelcontextprotocol/rust-sdk/commit/eb435c6f51864df74926ef115befce55c16b01ba
- https://github.com/modelcontextprotocol/rust-sdk
- https://osv.dev/vulnerability/GHSA-c9xm-49cp-xcr9
