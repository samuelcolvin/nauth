---
id: GHSA-j4c2-52v3-57j8
project: Logto
category: identity-proxy
published: 2026-12-07
severity: medium
cvss: 6.5
affected: ">= 1.15.0, <= 1.46.0"
fixed: "1.47.0"
class: DoS
relevance: low
summary: "Logto accepted imported password digests with unbounded cost parameters, letting an admin stall the server with one sign-in."
---

# GHSA-j4c2-52v3-57j8: Imported password digests with unbounded cost parameters can block the Logto server

## What happened
The Management API let admins import users with existing Argon2, Bcrypt or PBKDF2 digests without limiting the cost parameters. Signing in as such a user ran the hash at that cost on the request thread, so a crafted digest could block the process for hours with a single attempt.

## Relevance to nauth
nauth has no passwords. Secrets are HMAC-checked with fixed parameters in src/crypto.rs. Does not apply.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-j4c2-52v3-57j8
