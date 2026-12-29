---
id: GHSA-qv6v-2357-v3gm
project: Envoy AI Gateway
category: mcp-gateway
published: 2026-09-26
severity: medium
cvss: 4
affected: 0.3.0 to 0.7.0
fixed: "1.0.0"
class: secret in logs
relevance: low
summary: "aigw run logged the full config, including literal API keys, at info level."
---

# GHSA-qv6v-2357-v3gm:  aigw run logs full filterapi.Config (literal API keys) at Info level

## What happened
The CLI logged the filter configuration when starting its external process, and that configuration contained backend API keys in clear text.

## Relevance to nauth
Check nauth never logs NAUTH_SECRET, identity-provider client secrets, bearer tokens or Authorization headers, including at debug level and in telemetry spans (src/telemetry.rs).

## References
- https://github.com/theagentrouter/agent-router/security/advisories/GHSA-qv6v-2357-v3gm
