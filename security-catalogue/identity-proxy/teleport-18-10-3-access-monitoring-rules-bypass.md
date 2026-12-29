---
id: teleport-18-10-3-access-monitoring-rules-bypass
project: teleport
category: identity-proxy
published: 2026-08-19
severity: high
cvss: unknown
affected: unknown
fixed: "18.10.3"
class: auth bypass
relevance: low
summary: "Teleport Access Monitoring Rules ignored constrained requested resources when evaluating label conditions, so such requests skipped deny and notify rules."
---

# teleport-18-10-3-access-monitoring-rules-bypass: Access Monitoring Rules constrained-resource policy bypass

## What happened
Access Monitoring Rules evaluate access requests against resource label conditions to auto-deny, notify or auto-approve. Constrained requested resources were left out of that evaluation, so those requests could miss deny and notification rules and be judged only by the remaining auto-approve rules. Fixed in 18.10.3, announced in 18.10.7.

## Relevance to nauth
Not applicable: nauth has no access requests or approval workflows; admin actions are a single role in src/admin.rs.

## References
- https://goteleport.com/docs/changelog/
