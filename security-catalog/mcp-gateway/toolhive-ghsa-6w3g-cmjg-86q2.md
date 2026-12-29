---
id: GHSA-6w3g-cmjg-86q2
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-09-08
severity: medium
cvss: 5.8
affected: ">= 0.29.0, < 0.47.0"
fixed: "0.47.0"
class: SSRF via CIMD client_id
relevance: low
summary: "HTTPS client_id URLs bypassed the CIMD loopback gate and reached loopback services on the auth server host."
---

# GHSA-6w3g-cmjg-86q2: https client_id URLs bypass the CIMD loopback gate and reach loopback services on the auth server host

## What happened
Client ID Metadata Document support fetched https client_id URLs, and the loopback check could be bypassed, so unauthenticated requests made the server fetch internal services.

## Relevance to nauth
nauth does not support CIMD; if added, fetches must be strictly limited (no redirects, public addresses only, size and time limits).

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-6w3g-cmjg-86q2
