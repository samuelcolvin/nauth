---
id: VERCEL-2026-04-INCIDENT (no CVE or GHSA)
project: Vercel platform
category: js-web
published: 2026-04-19
severity: unknown
cvss: unknown
affected: Vercel platform (limited set of customers)
fixed: Incident closed 2026-10-16
class: platform breach / supply chain (OAuth app compromise)
relevance: low
summary: "Attacker reached internal Vercel systems via a compromised third-party AI tool and decrypted non-sensitive environment variables"
---

# VERCEL-2026-04-INCIDENT: Vercel April 2026 security incident

## What happened
Vercel disclosed on 2026-04-19 that an attacker had gained access to internal systems. The entry point was a compromise of Context.ai, a third-party AI tool used by a Vercel employee, which let the attacker take over the employee's Google Workspace account and then their Vercel account. For a limited set of customers, environment variables not marked sensitive were decrypted and must be treated as exposed; Vercel said none of its npm packages were compromised and closed the incident on 2026-10-16.

## Relevance to nauth
Not a code bug, but relevant to deploying nauth on a hosting platform: `NAUTH_SECRET` is the root of every nauth key, so it should be stored as a secret the platform cannot show again (Vercel's "sensitive" variables) and rotated if it was ever stored as a plain environment variable on an affected platform.

## References
- https://vercel.com/kb/bulletin/vercel-april-2026-security-incident
- https://vercel.com/kb/bulletin
- https://www.trendmicro.com/en_us/research/26/d/vercel-breach-oauth-supply-chain.html
