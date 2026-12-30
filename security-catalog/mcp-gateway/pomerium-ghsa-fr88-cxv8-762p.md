---
id: GHSA-fr88-cxv8-762p
project: Pomerium
category: mcp-gateway
published: 2026-12-16
severity: high
cvss: 7.4
affected: "<=0.34.3"
fixed: "0.34.4"
class: auth bypass (email parsing)
relevance: high
summary: "A quoted email address such as 'eve@corp.example@'@attacker.tld passed Pomerium's domain restriction."
---

# GHSA-fr88-cxv8-762p: Quoted Email Address Bypasses Domain Restriction

## What happened
Pomerium computed the domain of an email by splitting on the first @, so a quoted local part containing @corp.example made an address at attacker.tld look like it belonged to corp.example, granting access to every route restricted to that domain.

## Relevance to nauth
Highly relevant to nauth's signup.domains. nauth checks Google's hd claim and that the email ends with "@" + hd (src/gateway/login.rs around line 107), and normalize_email in src/gateway/manage.rs rejects addresses with more than one @ or any double quote, so this exact payload is refused. Keep a regression test with a quoted local part, and make sure GitHub sign-in cannot satisfy a domain rule since it has no hd claim.

## References
- https://github.com/pomerium/pomerium/security/advisories/GHSA-fr88-cxv8-762p
