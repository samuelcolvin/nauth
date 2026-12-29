---
id: GHSA-v885-m37m-j6vx
project: mcp-hub
category: mcp-gateway
published: 2026-12-17
severity: high
cvss: unknown
affected: ">= 1.0.0, <= 4.2.1"
fixed: "5.0.0"
class: missing authentication / exposed on all interfaces
relevance: low
summary: "The HTTP server had no authentication and listened on all interfaces."
---

# GHSA-v885-m37m-j6vx: HTTP server has no authentication and listens on all network interfaces: unauthenticated remote tool execution

## What happened
mcp-hub called listen without a host, binding every interface, and no route required authentication, giving remote tool execution to anyone on the network.

## Relevance to nauth
Check the upstream started by nauth binds to loopback only and that nauth's own listener address is explicit in config.

## References
- https://github.com/ravitemer/mcp-hub/security/advisories/GHSA-v885-m37m-j6vx
