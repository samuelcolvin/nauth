---
id: GHSA-5rmv-vp45-994h
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-01
severity: medium
cvss: 5.3
affected: "< 0.72.0"
fixed: "0.72.0"
class: DNS rebinding
relevance: low
summary: "The management API passed requests without Origin and did not check Host, so DNS rebinding could read GET responses."
---

# GHSA-5rmv-vp45-994h: DNS rebinding lets a web page read GET responses from the management API

## What happened
The Origin check let requests without an Origin through, and no Host check existed, so a rebinding page could read management API responses.

## Relevance to nauth
nauth checks Host and its same_origin() fails closed without Origin or fetch metadata. No action needed.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-5rmv-vp45-994h
