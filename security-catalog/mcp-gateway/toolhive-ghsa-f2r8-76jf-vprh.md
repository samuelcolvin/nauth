---
id: GHSA-f2r8-76jf-vprh
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-10-14
severity: high
cvss: 8.1
affected: ">= 0.9.1, < 0.52.0"
fixed: "0.52.0"
class: missing consent for DCR clients
relevance: high
summary: "The embedded authorization server issued codes and tokens to any self-registered client with no consent step."
---

# GHSA-f2r8-76jf-vprh: Authorization server issues codes to self-registered clients with no consent step

## What happened
Dynamically registered clients received authorization codes for signed-in users without the user approving them, so a link to the authorize endpoint gave an attacker's client tokens.

## Relevance to nauth
Directly relevant: nauth always shows a consent page for dynamic clients (src/gateway/oauth.rs consent.html). Keep consent mandatory with no auto-approval path.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-f2r8-76jf-vprh
