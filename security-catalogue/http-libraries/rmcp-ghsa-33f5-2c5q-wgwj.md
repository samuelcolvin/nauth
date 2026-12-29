---
id: GHSA-33f5-2c5q-wgwj, CVE-2026-63127
project: rmcp
category: http-libraries
published: 2026-09-16
severity: high
cvss: 8.2
affected: "<2.0.0"
fixed: "2.0.0"
class: authentication / authorization bypass
relevance: medium
summary: "rmcp: Missing Resource Field Validation in OAuth Protected Resource Metadata Discovery (CVE-2026-63127); fixed in 2.0.0"
---

# GHSA-33f5-2c5q-wgwj: RMCP: Missing Resource Field Validation in OAuth Protected Resource Metadata Discovery

## What happened
The rmcp crate was found to have this flaw: missing Resource Field Validation in OAuth Protected Resource Metadata Discovery. Affected versions: <2.0.0; fixed in 2.0.0. Flaws of this kind can let an attacker skip an authentication or authorization step, or leak credentials to the wrong party.

## Relevance to nauth
rmcp is the Rust MCP SDK. nauth does not depend on it, but nauth implements MCP authorization (OAuth 2.1 protected-resource metadata, bearer tokens) in front of MCP servers, so rmcp bugs in OAuth discovery, redirects, DNS rebinding and Streamable HTTP sessions are directly comparable to nauth's own code paths.

## References
- https://github.com/advisories/GHSA-33f5-2c5q-wgwj
- https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-33f5-2c5q-wgwj
- https://nvd.nist.gov/vuln/detail/CVE-2026-63127
- https://github.com/modelcontextprotocol/rust-sdk/pull/937
- https://github.com/modelcontextprotocol/rust-sdk/commit/c1a8b29ff2cc45e7820b900dae42cbb4958089ec
- https://osv.dev/vulnerability/GHSA-33f5-2c5q-wgwj
