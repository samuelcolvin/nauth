---
id: GHSA-q2cp-fxqr-p6x9
project: Logto
category: identity-proxy
published: 2026-12-07
severity: high
cvss: 7.5
affected: "= 1.46.0"
fixed: "1.47.0"
class: DoS
relevance: low
summary: "Logto SHA-crypt legacy password verification took quadratic time in password length, letting one long password stall the server."
---

# GHSA-q2cp-fxqr-p6x9: A long password makes SHA-crypt legacy password verification block the Logto server

## What happened
Logto 1.46.0 added sign-in for users imported with sha256-crypt or sha512-crypt digests. Computing those digests took time quadratic in the password length, ran on the request thread and accepted any length. One unauthenticated sign-in with a very long password for such a user could block the server for many seconds.

## Relevance to nauth
nauth has no passwords. Does not apply.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-q2cp-fxqr-p6x9
