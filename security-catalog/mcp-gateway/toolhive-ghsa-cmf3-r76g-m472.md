---
id: GHSA-cmf3-r76g-m472
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-10-22
severity: medium
cvss: 6.5
affected: ">= 0.47.0, < 0.56.0"
fixed: "0.56.0"
class: parameter source confusion
relevance: medium
summary: "Guards on GET /oauth/authorize read client_id from the query, but the OAuth library also read a multipart body."
---

# GHSA-cmf3-r76g-m472: Guards on /oauth/authorize miss a client_id sent in a multipart body

## What happened
Two guards used ParseForm, which only parses the query on GET, while fosite parsed a multipart body too, so a client_id in the body bypassed the guards.

## Relevance to nauth
Relevant pattern: validate exactly the parameters you later act on. nauth's authorize reads AuthorizeParams from the query only, and the token endpoint parses one form body and rejects duplicates (parse_form in src/gateway/oauth.rs). Check no handler reads a parameter from both query and body.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-cmf3-r76g-m472
