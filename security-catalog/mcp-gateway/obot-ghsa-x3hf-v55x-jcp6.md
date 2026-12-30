---
id: GHSA-x3hf-v55x-jcp6
project: Obot MCP Gateway
category: mcp-gateway
published: 2026-10-31
severity: high
cvss: 8
affected: ">= v0.26.0, <= v0.26.3"
fixed: v0.27.0
class: token theft via protected resource metadata
relevance: low
summary: "Obot trusted the resource identifier in a remote server's protected resource metadata without checking it matched the server."
---

# GHSA-x3hf-v55x-jcp6: Access token theft via unvalidated OAuth resource metadata

## What happened
As an MCP OAuth client, Obot accepted the resource value advertised in RFC 9728 metadata even when it named a different service, so a malicious server could obtain tokens scoped to another resource.

## Relevance to nauth
nauth is the resource server here: its /.well-known/oauth-protected-resource must advertise its own origin, and resource_ok in src/gateway/oauth.rs requires resource to be the site. Correct as is; this is the client-side counterpart.

## References
- https://github.com/obot-platform/obot/security/advisories/GHSA-x3hf-v55x-jcp6
