---
id: RUSTSEC-2026-0461, GHSA-4432-vg92-fqh6
project: rmcp
category: http-libraries
published: 2026-10-20
severity: unknown
cvss: unknown
affected: ">=3.0.0, <3.6.0"
fixed: "3.6.0"
class: parser resource exhaustion / DoS
relevance: medium
summary: "rmcp: Unbounded tool schema cache in Streamable HTTP server transport; fixed in 3.6.0"
---

# RUSTSEC-2026-0461: Unbounded tool schema cache in Streamable HTTP server transport

## What happened
The rmcp crate was found to have this flaw: unbounded tool schema cache in Streamable HTTP server transport. Affected versions: >=3.0.0, <3.6.0; fixed in 3.6.0. An unauthenticated client can typically trigger this to consume CPU or memory or crash the process.

## Relevance to nauth
rmcp is the Rust MCP SDK. nauth does not depend on it, but nauth implements MCP authorization (OAuth 2.1 protected-resource metadata, bearer tokens) in front of MCP servers, so rmcp bugs in OAuth discovery, redirects, DNS rebinding and Streamable HTTP sessions are directly comparable to nauth's own code paths.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0461.html
- https://github.com/advisories/GHSA-4432-vg92-fqh6
- https://crates.io/crates/rmcp
- https://github.com/modelcontextprotocol/rust-sdk/pull/1349
- https://osv.dev/vulnerability/RUSTSEC-2026-0461
