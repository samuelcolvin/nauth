---
id: RUSTSEC-2026-0457, GHSA-5p52-q7pq-9fq2
project: rmcp
category: http-libraries
published: 2026-10-22
severity: unknown
cvss: unknown
affected: ">=2.0.0, <3.7.0"
fixed: "3.7.0"
class: authentication / authorization bypass
relevance: medium
summary: "rmcp: OAuth client SSRF filter checks host strings, not resolved addresses; fixed in 3.7.0"
---

# RUSTSEC-2026-0457: OAuth client SSRF filter checks host strings, not resolved addresses

## What happened
The rmcp crate was found to have this flaw: OAuth client SSRF filter checks host strings, not resolved addresses. Affected versions: >=2.0.0, <3.7.0; fixed in 3.7.0. Flaws of this kind can let an attacker skip an authentication or authorization step, or leak credentials to the wrong party.

## Relevance to nauth
rmcp is the Rust MCP SDK. nauth does not depend on it, but nauth implements MCP authorization (OAuth 2.1 protected-resource metadata, bearer tokens) in front of MCP servers, so rmcp bugs in OAuth discovery, redirects, DNS rebinding and Streamable HTTP sessions are directly comparable to nauth's own code paths.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0457.html
- https://github.com/advisories/GHSA-5p52-q7pq-9fq2
- https://crates.io/crates/rmcp
- https://github.com/modelcontextprotocol/rust-sdk/commit/ac808abcb40d3c90c743a097cd97c7dfc8f71b5d
- https://osv.dev/vulnerability/RUSTSEC-2026-0457
