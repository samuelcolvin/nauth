---
id: GHSA-jfp6-4vv7-6m6c
project: Docker MCP Gateway
category: mcp-gateway
published: 2026-10-08
severity: medium
cvss: 6.5
affected: ">= 0.14.0, < 0.44.1"
fixed: "0.44.1"
class: denial of service
relevance: low
summary: "A malformed resource URI returned by a downstream MCP server crashed the gateway."
---

# GHSA-jfp6-4vv7-6m6c: Malformed downstream resource URI can crash Docker MCP Gateway

## What happened
Capability metadata from downstream servers was registered with the Go MCP SDK without validation. A resource URI such as a bare percent sign triggered a failure that took the whole gateway process down, affecting every client.

## Relevance to nauth
nauth does not parse MCP capability lists, so it cannot be crashed this way; the general lesson is that a proxy must not panic on upstream data. nauth streams upstream bodies without parsing them (src/gateway/proxy.rs).

## References
- https://github.com/docker/mcp-gateway/security/advisories/GHSA-jfp6-4vv7-6m6c
