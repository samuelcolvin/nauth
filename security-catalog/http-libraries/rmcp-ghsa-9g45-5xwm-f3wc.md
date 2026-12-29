---
id: GHSA-9g45-5xwm-f3wc, CVE-2026-64684
project: rmcp
category: http-libraries
published: 2026-09-17
severity: medium
cvss: 6.8
affected: "<2.1.0"
fixed: "2.1.0"
class: Host / authority / forwarded-header confusion
relevance: medium
summary: "rmcp: Custom HTTP headers leak to cross-origin redirect targets (CVE-2026-64684); fixed in 2.1.0"
---

# GHSA-9g45-5xwm-f3wc: RMCP: Custom HTTP headers leak to cross-origin redirect targets

## What happened
The rmcp crate was found to have this flaw: custom HTTP headers leak to cross-origin redirect targets. Affected versions: <2.1.0; fixed in 2.1.0. When the host or forwarding information one layer checks differs from what another layer routes on, attackers can reach virtual hosts or paths they should not, or poison caches and generated URLs.

## Relevance to nauth
rmcp is the Rust MCP SDK. nauth does not depend on it, but nauth implements MCP authorization (OAuth 2.1 protected-resource metadata, bearer tokens) in front of MCP servers, so rmcp bugs in OAuth discovery, redirects, DNS rebinding and Streamable HTTP sessions are directly comparable to nauth's own code paths.

## References
- https://github.com/advisories/GHSA-9g45-5xwm-f3wc
- https://github.com/modelcontextprotocol/rust-sdk/security/advisories/GHSA-9g45-5xwm-f3wc
- https://nvd.nist.gov/vuln/detail/CVE-2026-64684
- https://github.com/modelcontextprotocol/rust-sdk/pull/936
- https://github.com/modelcontextprotocol/rust-sdk/commit/496902b9cf2c8a947454718da31829ae776b969b
- https://osv.dev/vulnerability/GHSA-9g45-5xwm-f3wc
