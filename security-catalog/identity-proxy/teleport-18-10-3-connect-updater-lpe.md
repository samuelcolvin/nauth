---
id: teleport-18-10-3-connect-updater-lpe
project: teleport
category: identity-proxy
published: 2026-08-19
severity: high
cvss: unknown
affected: unknown
fixed: "18.10.3"
class: privilege escalation
relevance: low
summary: "The Teleport Connect per-machine Windows updater staged installers in a user-influenced ProgramData path, letting local users run code as SYSTEM."
---

# teleport-18-10-3-connect-updater-lpe: Teleport Connect Windows updater local privilege escalation

## What happened
The per-machine updater for the Teleport Connect desktop client on Windows put installers in a ProgramData location that standard users could influence. A local low-privilege user could swap in their own binary and have the updater service run it as SYSTEM. Fixed in 18.10.3 and announced in 18.10.7.

## Relevance to nauth
Not applicable: nauth ships no desktop client or self-updater.

## References
- https://goteleport.com/docs/changelog/
