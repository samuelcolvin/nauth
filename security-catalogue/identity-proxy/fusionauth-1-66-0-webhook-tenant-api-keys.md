---
id: fusionauth-1-66-0-webhook-tenant-api-keys
project: fusionauth
category: identity-proxy
published: 2026-05-05
severity: unknown
cvss: unknown
affected: "1.65.0"
fixed: "1.66.0"
class: privilege escalation
relevance: low
summary: "FusionAuth webhook APIs accepted tenant-scoped API keys although webhooks affect the whole installation; 1.66.0 requires global keys."
---

# fusionauth-1-66-0-webhook-tenant-api-keys: Webhook endpoints accepted tenant-scoped API keys

## What happened
FusionAuth 1.65.0 required global API keys on endpoints that affect the whole installation, but missed the webhook endpoints. A tenant-scoped key could still manage webhooks and read webhook attempt and event logs across tenants. 1.66.0 makes those endpoints refuse tenant-scoped keys and the X-FusionAuth-TenantId header.

## Relevance to nauth
Not applicable: nauth has no tenants and no webhooks, and its admin API in src/admin.rs has a single role.

## References
- https://fusionauth.io/docs/release-notes
