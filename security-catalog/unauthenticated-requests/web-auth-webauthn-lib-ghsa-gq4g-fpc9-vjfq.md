---
id: GHSA-gq4g-fpc9-vjfq
project: web-auth/webauthn-lib
category: unauthenticated-requests
published: 2026-07-07
severity: low
cvss: 2.9 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:P
affected: web-auth/webauthn-lib >= 4.9.0, < 5.3.5
fixed: "5.3.5"
class: user or path enumeration
relevance: low
summary: "The decoy credentials that hide unknown usernames come from one seed, and an empty secret makes them predictable."
---

# GHSA-gq4g-fpc9-vjfq: Fake credential list for unknown users is predictable when the secret is empty

## What happened
The library returns a stable list of decoy credential descriptors for an unknown username so that the assertion options look the same as for a real user. The list is derived from a single seed, and with an empty secret an attacker can compute it and tell decoys from real credentials.

Mechanism: The allowCredentials list in the assertion options returned for an unknown username.

## Relevance to nauth
nauth has no user name or password form: people sign in at Google or GitHub, and nauth's own endpoints do not answer differently for a known and an unknown person before sign-in. A private path gets the same 401 or 302 whether or not the application has it, because nauth does not ask the application first. An id nauth did not issue is refused without reading the store, and one it did issue costs a read, which is a timing difference only for someone who already holds a real id. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23.

## References
- https://github.com/advisories/GHSA-gq4g-fpc9-vjfq
- https://github.com/web-auth/webauthn-framework/security/advisories/GHSA-gq4g-fpc9-vjfq
