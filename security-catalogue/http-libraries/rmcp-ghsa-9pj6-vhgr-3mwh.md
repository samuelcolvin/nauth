---
id: GHSA-9pj6-vhgr-3mwh, CVE-2026-63128
project: rmcp
category: http-libraries
published: 2026-09-16
severity: high
cvss: 7.5
affected: "<2.0.0"
fixed: "2.0.0"
class: cookie / session handling
relevance: medium
summary: "rmcp: Unauthenticated permanent session-table leak in rmcp Streamable HTTP server transport leads to remote denial-of-service (CVE-2026-63128); fixed in 2.0.0"
---

# GHSA-9pj6-vhgr-3mwh: RMCP: Unauthenticated permanent session-table leak in rmcp Streamable HTTP server transport leads to remote denial-of-service

## What happened
The rmcp crate was found to have this flaw: unauthenticated permanent session-table leak in rmcp Streamable HTTP server transport leads to remote denial-of-service. Affected versions: <2.0.0; fixed in 2.0.0. Cookie and session flaws of this kind can leak or fixate session state, or let one origin affect another.

## Relevance to nauth
rmcp is the Rust MCP SDK. nauth does not depend on it, but nauth implements MCP authorization (OAuth 2.1 protected-resource metadata, bearer tokens) in front of MCP servers, so rmcp bugs in OAuth discovery, redirects, DNS rebinding and Streamable HTTP sessions are directly comparable to nauth's own code paths.

## References
- https://github.com/advisories/GHSA-9pj6-vhgr-3mwh
- https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-9pj6-vhgr-3mwh
- https://nvd.nist.gov/vuln/detail/CVE-2026-63128
- https://github.com/modelcontextprotocol/rust-sdk/pull/934
- https://github.com/modelcontextprotocol/rust-sdk/commit/dfa7fd6f9309deab60bea230b041be9a3fcda846
- https://osv.dev/vulnerability/GHSA-9pj6-vhgr-3mwh
