---
id: GHSA-gxpp-wxcp-37jf
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-10-14
severity: medium
cvss: 4.8
affected: ">= 0.45.0, < 0.54.0"
fixed: "0.54.0"
class: replay protection bypass
relevance: low
summary: "The JWT-bearer replay check could be bypassed by re-encoding an assertion with no jti."
---

# GHSA-gxpp-wxcp-37jf: JWT-bearer replay check is bypassed by re-encoding an assertion that has no jti

## What happened
Without jti, the replay key was a hash of the raw form value; re-encoding the same assertion produced a new key and allowed reuse.

## Relevance to nauth
nauth has no JWT bearer grant. Not applicable.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-gxpp-wxcp-37jf
