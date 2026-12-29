---
id: GHSA-frpg-5vp2-p974
project: Microsoft MCP Gateway
category: mcp-gateway
published: 2026-10-16
severity: high
cvss: unknown
affected: "< 1.0.0"
fixed: "1.0.0"
class: resource name collision / tenant takeover
relevance: low
summary: "Creating a resource named like an existing Kubernetes object let a user take over the built-in tool gateway and reach other users' workloads."
---

# GHSA-frpg-5vp2-p974: Kubernetes name collisions allow takeover of the built-in tool gateway and access to other users' workloads

## What happened
The gateway deployed adapters and tools as StatefulSets and Services named after the user-chosen resource name in the gateway's own namespace. A name that collided with an existing object, including the built-in tool gateway, was accepted, letting one user hijack routing for others.

## Relevance to nauth
nauth does not create infrastructure from user input. Not applicable.

## References
- https://github.com/microsoft/mcp-gateway/security/advisories/GHSA-frpg-5vp2-p974
