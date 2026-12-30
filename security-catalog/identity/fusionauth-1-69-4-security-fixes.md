---
id: fusionauth-1-69-4-security-fixes
project: fusionauth
category: identity
published: 2026-10-14
severity: unknown
cvss: unknown
affected: "< 1.69.4"
fixed: "1.69.4"
class: account takeover
relevance: low
summary: "FusionAuth 1.69.4 fixed several undisclosed vulnerabilities that could lead to account takeover, privilege escalation, authentication bypass or data exposure."
---

# fusionauth-1-69-4-security-fixes: Multiple vulnerabilities leading to account takeover, privilege escalation or auth bypass

## What happened
FusionAuth 1.69.4 is a security-only release. The notes say it fixes multiple vulnerabilities that could cause account takeover, privilege escalation, authentication bypass or exposure of sensitive information, that there is no evidence of exploitation, and that all customers should update as soon as possible. No technical details are given.

## Relevance to nauth
No details are published, so there is nothing specific to compare. The classes named (account takeover, auth bypass) map to src/gateway/login.rs admit() and the callback state handling, and src/gateway/oauth.rs.

## References
- https://fusionauth.io/docs/release-notes
