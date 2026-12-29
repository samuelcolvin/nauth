---
id: GHSA-3qgx-4x8m-wwhg
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-11-06
severity: medium
cvss: 4.3
affected: "<= 1.2.0"
fixed: "1.2.1"
class: secret exposure
relevance: low
summary: "The earlier fix still passed the MCP session encryption seed to the extproc sidecar as a container argument."
---

# GHSA-3qgx-4x8m-wwhg: Incomplete fix for GHSA-r86v-rw5r-2cpj: extproc sidecar still receives the MCP session seed as a container argument

## What happened
After GHSA-r86v-rw5r-2cpj, the seed that protects session ids was still visible in the sidecar's container arguments, readable by anyone allowed to get pods in the namespace.

## Relevance to nauth
nauth reads NAUTH_SECRET from the environment. Check nauth never logs it or passes it on a child process command line when starting the upstream (src/upstream.rs).

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-3qgx-4x8m-wwhg
