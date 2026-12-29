---
id: GHSA-q382-vc8q-7jhj
project: MCP Go SDK
category: mcp-oauth-jwt
published: 2026-03-19
severity: high
cvss: 8.2
affected: github.com/modelcontextprotocol/go-sdk <= 1.4.0
fixed: github.com/modelcontextprotocol/go-sdk 1.4.1
class: other
relevance: low
summary: "Improper handling of null Unicode character when parsing JSON in github.com/modelcontextprotocol/go-sdk"
---

# GHSA-q382-vc8q-7jhj: Improper handling of null Unicode character when parsing JSON in github.com/modelcontextprotocol/go-sdk

## What happened
The MCP Go SDK advisory "Improper handling of null Unicode character when parsing JSON in github.com/modelcontextprotocol/go-sdk" was published on 2026-03-19. When combined with duplicate keys, the described behavior leads to a "last key wins" resolution that could override the intended MCP message. This had the potential for: The segmentio/encoding package was patched with a fix in https://github.com/segmentio/encoding/commit/7d5a25dbc5da13aed3cb047a127e4d0e96f536fb and a new version of the package was released (v0.5.4). The SDK switched to the patched version of the dependency in 724dd47aa. Users are advised to update to v1.4.1 to resolve this issue. Affected: github.com/modelcontextprotocol/go-sdk <= 1.4.0. Fixed: github.com/modelcontextprotocol/go-sdk 1.4.1.

## Relevance to nauth
No matching code path in nauth was identified; recorded for completeness of the MCP/OAuth ecosystem review.

## References
- https://github.com/advisories/GHSA-q382-vc8q-7jhj
- https://github.com/modelcontextprotocol/go-sdk/security/advisories/GHSA-q382-vc8q-7jhj
- https://github.com/modelcontextprotocol/go-sdk/commit/724dd47aa3431b9d4cf9ac2eebbf7b38a629afca
- https://github.com/segmentio/encoding/commit/7d5a25dbc5da13aed3cb047a127e4d0e96f536fb
