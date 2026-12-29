---
id: GHSA-8fxq-53rx-ph5f
project: Coder
category: unauthenticated-requests
published: 2026-08-20
severity: low
cvss: 3.7 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N
affected: github.com/coder/coder/v2 >= 2.34.0, < 2.34.2; github.com/coder/coder/v2 >= 2.33.0, < 2.33.8; github.com/coder/coder/v2 >= 2.30.0, < 2.32.7; github.com/coder/coder/v2 < 2.29.17
fixed: 2.34.2, 2.33.8, 2.32.7, 2.29.17
class: user or path enumeration
relevance: low
summary: "The password \"hunter2\" matches accounts with no hash, and the following check returns 403 with the login type instead of 401."
---

# GHSA-8fxq-53rx-ph5f: Placeholder hash turns a failed login into a 403 that reveals the login type

## What happened
Password comparison used a placeholder hash of a well-known string when the stored hash was empty. Submitting that string matched nonexistent and SSO-only accounts, and the next check returned 403 disclosing the login type. Password accounts got 401.

Mechanism: A 403 naming the account's login type versus a 401 from the login endpoint.

## Relevance to nauth
nauth has no user name or password form: people sign in at Google or GitHub, and nauth's own endpoints do not answer differently for a known and an unknown person before sign-in. A private path gets the same 401 or 302 whether or not the application has it, because nauth does not ask the application first. An id nauth did not issue is refused without reading the store, and one it did issue costs a read, which is a timing difference only for someone who already holds a real id. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23.

## References
- https://github.com/advisories/GHSA-8fxq-53rx-ph5f
- https://github.com/coder/coder/security/advisories/GHSA-8fxq-53rx-ph5f
- https://github.com/coder/coder/pull/26205
- https://github.com/coder/coder/commit/35a7dc8ab9c7f15ce05d963947823ee31224512f
- https://github.com/coder/coder/releases/tag/v2.29.17
- https://github.com/coder/coder/releases/tag/v2.32.7
