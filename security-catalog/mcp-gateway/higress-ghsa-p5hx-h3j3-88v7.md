---
id: GHSA-p5hx-h3j3-88v7
project: Higress
category: mcp-gateway
published: 2026-11-06
severity: high
cvss: unknown
affected: ">= 2.0.0, <= 2.2.4"
fixed: "2.2.5"
class: auth bypass via path traversal
relevance: medium
summary: "ext-auth in envoy mode built the authorizer path including the query, so ../ in a query value changed the path checked."
---

# GHSA-p5hx-h3j3-88v7: Query-carried path traversal in ext-auth envoy mode bypasses authentication

## What happened
The plugin sent path.Join(prefix, ctx.Path()) to the external authorizer, and ctx.Path() included the query string. A query containing ../ made the authorizer evaluate a different, allowed path while the original request went upstream.

## Relevance to nauth
Relevant to how nauth decides public versus protected paths: the decision must use the same path the upstream receives. src/server.rs route checks crate::path::check(path) and is_reserved(path) on uri().path(), excluding the query. Check public-path matching handles percent-encoded slashes and dot segments the same way the upstream will.

## References
- https://github.com/higress-group/higress/security/advisories/GHSA-p5hx-h3j3-88v7
