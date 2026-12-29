---
id: GHSA-rvvw-pm5j-56jp
project: Logto
category: identity-proxy
published: 2026-12-07
severity: high
cvss: 7.5
affected: "@logto/core-kit >= 2.1.0, <= 2.14.0; @logto/core >= 1.9.0, <= 1.46.0"
fixed: "@logto/core-kit 2.15.0; @logto/core 1.47.0"
class: DoS
relevance: low
summary: "Logto ran quadratic password-policy scans even on over-long passwords, letting one unauthenticated request stall the server."
---

# GHSA-rvvw-pm5j-56jp: A long password makes the password policy check block the Logto server

## What happened
Logto's password policy checker noted that a password was too long but still ran its repetition, sequence and word scans over all of it. Those scans are quadratic, the routes had no length limit beyond the 1 MB body cap, and registration is open to visitors, so one request could block the server.

## Relevance to nauth
nauth has no passwords or password policy. Does not apply.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-rvvw-pm5j-56jp
