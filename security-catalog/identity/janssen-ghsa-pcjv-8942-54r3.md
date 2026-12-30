---
id: GHSA-pcjv-8942-54r3
project: Janssen Project
category: identity
published: 2026-09-07
severity: high
cvss: unknown
affected: "<= 2.3.0"
fixed: ">= 2.4.0"
class: broken access control
relevance: low
summary: "Janssen Config API called its external authorization script but ignored the result"
---

# GHSA-pcjv-8942-54r3: Config API does not enforce the external authorization script result

## What happened
Janssen's Config API authorization filter called the configured external authorization script for reference tokens and then discarded the boolean it returned, letting the request through. For JWT tokens it never called the script at all. Deployments that used the script to deny certain requests got no protection from it.

## Relevance to nauth
nauth has no external authorization hooks. The pattern to avoid is computing an authorization decision and not acting on it; in nauth, results of Token::allows() and scope checks in src/gateway/auth.rs and src/admin/api.rs must gate the request.

## References
- https://github.com/JanssenProject/jans/security/advisories/GHSA-pcjv-8942-54r3
