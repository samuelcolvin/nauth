---
id: GHSA-p8h5-jjx3-27hf
project: authentik
category: identity-proxy
published: 2026-11-25
severity: high
cvss: 8.1
affected: "<= 2026.5.8; <= 2026.8.6"
fixed: 2026.5.9, 2026.8.7
class: XSS
relevance: low
summary: "Opening a sent email in the authentik event log executed any script contained in it."
---

# GHSA-p8h5-jjx3-27hf: Cross-site scripting via sent emails in the event log

## What happened
The admin event log could display emails authentik had sent, and rendering them ran embedded scripts. Anyone allowed to create events (by default superusers and outposts) could add such an email and run JavaScript in the session of whoever opened it.

## Relevance to nauth
nauth sends no email and has no web admin UI that renders stored content; the admin API is JSON only. Not applicable.

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-p8h5-jjx3-27hf
