---
id: GHSA-vq2m-q387-8w6c
project: Higress
category: mcp-gateway
published: 2026-11-06
severity: high
cvss: unknown
affected: ">= 2.1.6, <= 2.2.4"
fixed: "2.2.5"
class: path traversal
relevance: medium
summary: "ai-proxy joined basePath with the request target including its query, so ../ in the query escaped basePath."
---

# GHSA-vq2m-q387-8w6c: Query-carried path traversal escapes ai-proxy basePath and reaches unintended upstream APIs

## What happened
The upstream path was built with path.Join(basePath, requestTarget), and the request target included the query string, so slashes and dot segments in a query value were normalised into the path and reached other upstream APIs.

## Relevance to nauth
nauth forwards the path and query unchanged after split_auth_param and validates paths with src/path.rs. Check that nauth never joins or normalises path and query together, and that the path check runs on the raw path.

## References
- https://github.com/higress-group/higress/security/advisories/GHSA-vq2m-q387-8w6c
