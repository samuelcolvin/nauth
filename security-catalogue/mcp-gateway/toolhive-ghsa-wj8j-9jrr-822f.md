---
id: GHSA-wj8j-9jrr-822f
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-10-14
severity: medium
cvss: 5.9
affected: ">= 0.45.0, < 0.54.0"
fixed: "0.54.0"
class: denial of service
relevance: low
summary: "private_key_jwt DCR accepted RSA keys of any size, allowing CPU exhaustion."
---

# GHSA-wj8j-9jrr-822f: Dynamic client registration accepts RSA keys of any size, which allows CPU exhaustion

## What happened
Client public keys were not size-checked, so huge keys made signature verification very slow.

## Relevance to nauth
nauth does not support private_key_jwt. Not applicable.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-wj8j-9jrr-822f
