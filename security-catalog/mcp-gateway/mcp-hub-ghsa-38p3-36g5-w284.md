---
id: GHSA-38p3-36g5-w284
project: mcp-hub
category: mcp-gateway
published: 2026-12-17
severity: medium
cvss: unknown
affected: ">= 1.0.0, <= 4.2.1"
fixed: "5.0.0"
class: DNS rebinding / CSRF
relevance: low
summary: "The hub checked neither Host nor Origin, so web pages could drive its API."
---

# GHSA-38p3-36g5-w284: No Host or Origin validation: web pages can drive the hub API (cross-site requests, DNS rebinding)

## What happened
No route validated Host or Origin, so cross-site requests and DNS rebinding could reach state-changing routes that needed no authentication.

## Relevance to nauth
nauth validates Host. No action needed.

## References
- https://github.com/ravitemer/mcp-hub/security/advisories/GHSA-38p3-36g5-w284
