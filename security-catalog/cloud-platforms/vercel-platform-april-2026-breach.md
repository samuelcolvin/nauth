---
id: vercel-april-2026-security-incident
project: Vercel platform
category: cloud-platforms
published: 2026-04-19
severity: unknown
cvss: unknown
affected: Vercel internal systems; customer environment variables not marked sensitive
fixed: Incident response; dashboard changes for sensitive variables
class: OAuth supply-chain compromise / secret exposure
relevance: medium
exploited: "yes"
summary: "An employee's Google Workspace account was compromised through a third-party AI tool, and the attacker enumerated customer environment variables not marked sensitive."
---

# vercel-april-2026-security-incident: Breach via a compromised third-party AI tool's Google Workspace OAuth app

## What happened
Vercel disclosed in April 2026 that attackers reached internal systems after a Vercel employee's Google Workspace account was compromised through a breach at a third-party AI platform with an OAuth app in the workspace. From there the attacker accessed customer environment variables that were not flagged as sensitive and so not encrypted at rest, and used them to get further access. Vercel advised customers to review and rotate secrets and to use the sensitive variable feature.

## Relevance to nauth
nauth's root secret is NAUTH_SECRET and it holds provider client secrets; check the documentation and defaults steer operators to store them as secrets, that nauth never logs or exposes them (telemetry, error pages, admin API), and that rotating NAUTH_SECRET invalidates sessions and tokens.

Not a code bug, but relevant to deploying nauth on a hosting platform: `NAUTH_SECRET` is the root of every nauth key, so it should be stored as a secret the platform cannot show again (Vercel's "sensitive" variables) and rotated if it was ever stored as a plain environment variable on an affected platform.

## References
- https://www.bleepingcomputer.com/news/security/vercel-confirms-breach-as-hackers-claim-to-be-selling-stolen-data/
- https://www.trendmicro.com/en_us/research/26/d/vercel-breach-oauth-supply-chain.html
- https://vercel.com/kb/bulletin/vercel-april-2026-security-incident
- https://vercel.com/kb/bulletin
