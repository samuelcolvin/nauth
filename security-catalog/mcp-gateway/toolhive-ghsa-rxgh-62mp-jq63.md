---
id: GHSA-rxgh-62mp-jq63
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-10-08
severity: medium
cvss: unknown
affected: "<= 0.51.3"
fixed: "0.51.4"
class: fail-open on decode error
relevance: medium
summary: "The tool allow-list was skipped when the tool-call filter could not decode the body."
---

# GHSA-rxgh-62mp-jq63: Tool allow-list is skipped when the tool-call filter cannot decode the body

## What happened
The middleware enforced the allow-list only when JSON decoding succeeded; on error it passed the request on, and lenient backends still executed it.

## Relevance to nauth
Fail-open on parse errors is a general risk; nauth's auth does not parse bodies, but its own handlers should refuse rather than pass on malformed input.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-rxgh-62mp-jq63
