---
id: teleport-18-10-3-integration-routing-rce
project: teleport
category: identity-proxy
published: 2026-08-19
severity: high
cvss: unknown
affected: unknown
fixed: "18.10.3"
class: remote code execution
relevance: low
summary: "MCP and other apps without integration support could trigger Teleport proxy-local integration routing, letting users who edit app_server resources run code."
---

# teleport-18-10-3-integration-routing-rce: Proxy-local application integration routing remote code execution for unsupported apps

## What happened
Applications that do not support integrations, such as MCP apps, could still trigger integration-backed routing inside the Teleport proxy. An authenticated user allowed to create or update app_server resources could make unsupported app metadata execute through proxy-local integration handling instead of normal App Service routing. Fixed in 18.10.3 and announced in 18.10.7.

## Relevance to nauth
Not applicable: nauth has one configured upstream command in src/upstream.rs and no user-defined app resources or integrations; admins cannot change the upstream through the admin API.

## References
- https://goteleport.com/docs/changelog/
