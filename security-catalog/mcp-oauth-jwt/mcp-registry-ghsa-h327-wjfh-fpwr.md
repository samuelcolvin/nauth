---
id: GHSA-h327-wjfh-fpwr
project: MCP Registry
category: mcp-oauth-jwt
published: 2026-11-27
severity: low
cvss: unknown
affected: github.com/modelcontextprotocol/registry >= 0.0.1, < 1.1.0
fixed: github.com/modelcontextprotocol/registry 1.1.0
class: other
relevance: low
summary: "Concurrent publishes could mark multiple versions of a server as latest"
---

# GHSA-h327-wjfh-fpwr: Concurrent publishes could mark multiple versions of a server as latest

## What happened
The MCP Registry advisory "Concurrent publishes could mark multiple versions of a server as latest" was published on 2026-11-27. A publisher authorized for a server could publish two versions concurrently and leave both marked as latest. Clients relying on that flag could select an unintended version of that server. The inconsistency was confined to a server the publisher already had permission to update. Versions before v1.1.0 are affected. Upgrade to v1.1.0 or later. The registry serializes publishes for each server name, and a database constraint enforces a single latest version per server. Fix #528 · v1.1.0 release Affected: github.com/modelcontextprotocol/registry >= 0.0.1, < 1.1.0. Fixed: github.com/modelcontextprotocol/registry 1.1.0.

## Relevance to nauth
No matching code path in nauth was identified; recorded for completeness of the MCP/OAuth ecosystem review.

## References
- https://github.com/advisories/GHSA-h327-wjfh-fpwr
- https://github.com/modelcontextprotocol/registry/security/advisories/GHSA-h327-wjfh-fpwr
