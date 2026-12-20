---
id: microsoft-entra-connect-health-api-exploitation
project: Microsoft Entra Connect Health
category: commercial
published: 2026-11-21
severity: unknown
cvss: unknown
affected: Entra Connect Health API from 2026-07-23 to 2026-11-19
fixed: Server-side fix deployed 2026-11-19
class: API authorization flaw / tenant metadata exposure
relevance: medium
exploited: yes
summary: "A flaw introduced in the Entra Connect Health API was exploited to read admin emails and tenant configuration across customers."
---

# microsoft-entra-connect-health-api-exploitation: Exploited Connect Health API flaw exposed tenant metadata

## What happened
Microsoft notified customers that a vulnerability introduced in the Entra Connect Health API on 2026-07-23 and found on 2026-11-09 had been exploited. Unauthorised parties read tenant-level metadata such as administrator and technical contact emails, tenant IDs and domains, licence tier and sync status, plus an expired certificate. Microsoft deployed a server-side fix on 2026-11-19 and said no passwords, tokens or valid keys were exposed.

## Relevance to nauth
nauth's management plane is the admin API and SCIM endpoint (src/admin.rs, src/scim.rs). Check they need their own credential, cannot be reached through the proxied path space or by an ordinary user token, and that role checks are enforced per endpoint.

## References
- https://www.bleepingcomputer.com/news/security/microsoft-entra-connect-health-flaw-exploited-to-steal-tenant-data/
