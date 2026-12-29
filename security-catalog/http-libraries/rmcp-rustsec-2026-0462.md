---
id: RUSTSEC-2026-0462, GHSA-c9f9-cp8h-jcj5
project: rmcp
category: http-libraries
published: 2026-11-05
severity: unknown
cvss: unknown
affected: ">=0.2.0, <3.9.0"
fixed: "3.9.0"
class: parser resource exhaustion / DoS
relevance: medium
summary: "rmcp: Unbounded response body buffering in Streamable HTTP clients; fixed in 3.9.0"
---

# RUSTSEC-2026-0462: Unbounded response body buffering in Streamable HTTP clients

## What happened
The rmcp crate was found to have this flaw: unbounded response body buffering in Streamable HTTP clients. Affected versions: >=0.2.0, <3.9.0; fixed in 3.9.0. An unauthenticated client can typically trigger this to consume CPU or memory or crash the process.

## Relevance to nauth
rmcp is the Rust MCP SDK. nauth does not depend on it, but nauth implements MCP authorization (OAuth 2.1 protected-resource metadata, bearer tokens) in front of MCP servers, so rmcp bugs in OAuth discovery, redirects, DNS rebinding and Streamable HTTP sessions are directly comparable to nauth's own code paths.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0462.html
- https://github.com/advisories/GHSA-c9f9-cp8h-jcj5
- https://crates.io/crates/rmcp
- https://github.com/modelcontextprotocol/rust-sdk/commit/3e0156c1eaf1573a1b878e2a8998d2fa2d0b1439
- https://osv.dev/vulnerability/RUSTSEC-2026-0462
