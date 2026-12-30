---
id: GHSA-xvgc-x6cg-965m
project: Logto
category: identity
published: 2026-12-07
severity: medium
cvss: 4.8
affected: "<= 1.46.0"
fixed: "1.47.0"
class: auth bypass
relevance: high
summary: "Logto accepted emails with more than one @ or comma lists, so domain checks read a different domain than the one receiving the code."
---

# GHSA-xvgc-x6cg-965m: Email identifiers with more than one @ let email domain checks read a different domain than the one that receives the verification code

## What happened
Logto's email format check only required non-space text around an `@`, so values like `x@corp.example@attacker.example`, or comma-separated lists, were accepted. The verification code went to the attacker-chosen domain, while domain-based decisions such as allowlists and automatic organization membership read a different domain from the same string. A visitor could thus register with a verified email for a domain they did not control.

## Relevance to nauth
nauth makes the same domain decision in `admit()` (src/gateway/login.rs). `normalize_email()` in src/gateway/manage.rs rejects any value with more than one `@`, whitespace, quotes or angle brackets, and domains mode also requires Google's `hd` claim to match a configured domain and the email to end with `@<hd>`. Keep tests for multi-@, comma and quoted local parts.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-xvgc-x6cg-965m
