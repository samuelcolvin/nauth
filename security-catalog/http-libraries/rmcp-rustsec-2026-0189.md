---
id: RUSTSEC-2026-0189, GHSA-89vp-x53w-74fx, CVE-2026-42559, GHSA-fvh2-gm75-j4j7, RUSTSEC-2026-0140
project: rmcp
category: http-libraries
published: 2026-04-29
severity: high
cvss: 8.8
affected: "<1.4.0"
fixed: "1.4.0"
class: other
relevance: medium
summary: "rmcp: DNS rebinding vulnerability in rmcp Streamable HTTP server transport (CVE-2026-42559); fixed in 1.4.0"
---

# RUSTSEC-2026-0189: DNS rebinding vulnerability in rmcp Streamable HTTP server transport

## What happened
The rmcp crate was found to have this flaw: DNS rebinding vulnerability in rmcp Streamable HTTP server transport. Affected versions: <1.4.0; fixed in 1.4.0. See the advisory for details of the impact.

## Relevance to nauth
rmcp is the Rust MCP SDK. nauth does not depend on it, but nauth implements MCP authorization (OAuth 2.1 protected-resource metadata, bearer tokens) in front of MCP servers, so rmcp bugs in OAuth discovery, redirects, DNS rebinding and Streamable HTTP sessions are directly comparable to nauth's own code paths.

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0189.html
- https://github.com/advisories/GHSA-89vp-x53w-74fx
- https://github.com/advisories/GHSA-fvh2-gm75-j4j7
- https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-89vp-x53w-74fx
- https://github.com/nubo-db/dynoxide/security/advisories/GHSA-fvh2-gm75-j4j7
- https://nvd.nist.gov/vuln/detail/CVE-2026-42559
- https://github.com/modelcontextprotocol/rust-sdk/issues/815
- https://osv.dev/vulnerability/RUSTSEC-2026-0189
