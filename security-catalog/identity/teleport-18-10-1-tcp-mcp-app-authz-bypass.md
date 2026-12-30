---
id: teleport-18-10-1-tcp-mcp-app-authz-bypass
project: teleport
category: identity
published: 2026-08-19
severity: high
cvss: unknown
affected: unknown
fixed: "18.10.1"
class: auth bypass
relevance: low
summary: "When several Teleport apps shared one public address, authorization could be checked against one app while the TCP or MCP connection was routed to another."
---

# teleport-18-10-1-tcp-mcp-app-authz-bypass: Application Access authorization bypass for TCP/MCP apps sharing a public address

## What happened
Teleport resolves which application a connection is for both when authorizing and when routing. With multiple application resources on the same public address, these two lookups could pick different apps, so a user allowed into one app could have their live TCP or MCP connection dispatched to another app they were not allowed to reach. Fixed in private release 18.10.1, announced in 18.10.7.

## Relevance to nauth
nauth protects exactly one site with one upstream pool, so there is no app-selection step that could disagree with the authorization decision. The general lesson (authorize the same object you route to) is already met because src/server.rs authorizes and src/gateway/proxy.rs forwards the same request to the same upstream.

## References
- https://goteleport.com/docs/changelog/
