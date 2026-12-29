---
id: GHSA-4g5q-jhqv-4j6c
project: Pangolin
category: identity-proxy
published: 2026-11-30
severity: medium
cvss: unknown
affected: "< 1.27.2"
fixed: "1.27.2"
class: SSRF
relevance: low
summary: "Alert webhooks and HTTP log streaming fetch admin-configured URLs with no IP validation"
---

# GHSA-4g5q-jhqv-4j6c: Server-Side Request Forgery via alert webhook and HTTP log streaming endpoints

## What happened

Pangolin's alert webhook and HTTP log destination features called fetch on admin-supplied URLs without restricting the target address. A compromised admin account could reach internal services and cloud metadata endpoints.

## Relevance to nauth

nauth has no webhooks or log streaming. Not applicable.

## References

- https://github.com/fosrl/pangolin/security/advisories/GHSA-4g5q-jhqv-4j6c
