---
id: GHSA-g3h2-7q8p-c2jv
project: ToolHive (Stacklok)
category: mcp-gateway
published: 2026-12-01
severity: medium
cvss: 4.2
affected: ">= 0.21.0, < 0.72.0"
fixed: "0.72.0"
class: CSRF / SSRF
relevance: low
summary: "A cross-site GET to /skills/content made the local server fetch an attacker-chosen reference."
---

# GHSA-g3h2-7q8p-c2jv: Cross-site GET to /skills/content makes the server fetch an attacker-chosen ref

## What happened
The management API pulled or cloned whatever reference a GET query named, and GETs were not protected against cross-site use.

## Relevance to nauth
Check nauth has no state-changing or fetch-triggering GET routes.

## References
- https://github.com/stacklok/toolhive/security/advisories/GHSA-g3h2-7q8p-c2jv
