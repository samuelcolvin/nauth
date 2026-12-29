---
id: GHSA-r86v-rw5r-2cpj
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-10-07
severity: medium
cvss: 4.3
affected: "<= 1.2.0"
fixed: "1.2.1"
class: secret exposure
relevance: low
summary: "The MCP session encryption seed was passed as a literal container argument in the pod spec."
---

# GHSA-r86v-rw5r-2cpj: MCP session-encryption seed passed as literal container.Args in pod spec

## What happened
The controller put the seed on the command line of the gateway container, so anyone able to read pod specs could recover it and forge session ids.

## Relevance to nauth
Same check as GHSA-3qgx-4x8m-wwhg: keep NAUTH_SECRET out of argv and logs.

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-r86v-rw5r-2cpj
