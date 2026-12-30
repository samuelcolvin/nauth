---
id: GHSA-6mhr-q7v5-2vvh
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-14
severity: medium
cvss: 4.2
affected: ">= 0.2.4, <= 0.79.1"
fixed: "0.80.0"
class: WWW-Authenticate relay / metadata confusion
relevance: high
summary: "A proxy acting as the OAuth protected resource relayed the backend's WWW-Authenticate challenge to clients."
---

# GHSA-6mhr-q7v5-2vvh: Proxy with OIDC relays the backend's WWW-Authenticate challenge to its clients

## What happened
When the proxy validates client tokens itself, it should send its own challenge pointing at its own protected resource metadata. It passed through the backend's 401 challenge, which could point clients at the backend's authorization server and resource metadata, confusing clients or leaking tokens to the wrong place.

## Relevance to nauth
Directly relevant: nauth is the protected resource for the application. Check src/gateway/proxy.rs and headers.rs: if the upstream returns 401 with WWW-Authenticate (for example an MCP SDK default), nauth should not pass a challenge that names another authorization server or resource_metadata URL. Consider dropping or rewriting upstream WWW-Authenticate on authenticated requests.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-6mhr-q7v5-2vvh
