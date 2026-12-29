---
id: GHSA-qxrw-f6fh-34r7
project: Lemmy
category: unauthenticated-requests
published: 2026-05-06
severity: medium
cvss: 5.5 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:P
affected: lemmy_api <= 0.19.1-rc.1
fixed: unknown
class: user or path enumeration
relevance: low
summary: "/api/v4/account/auth/resend_verification_email answers differently for registered and unregistered addresses."
---

# GHSA-qxrw-f6fh-34r7: Resend-verification endpoint returns the lookup error for unknown emails

## What happened
The unauthenticated endpoint looks up the submitted address and returns the lookup error to the caller. Registered and unregistered addresses therefore get different responses.

Mechanism: The error response of /api/v4/account/auth/resend_verification_email.

## Relevance to nauth
nauth has no user name or password form: people sign in at Google or GitHub, and nauth's own endpoints do not answer differently for a known and an unknown person before sign-in. A private path gets the same 401 or 302 whether or not the application has it, because nauth does not ask the application first. An id nauth did not issue is refused without reading the store, and one it did issue costs a read, which is a timing difference only for someone who already holds a real id. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23.

## References
- https://github.com/advisories/GHSA-qxrw-f6fh-34r7
- https://github.com/LemmyNet/lemmy/security/advisories/GHSA-qxrw-f6fh-34r7
- https://github.com/LemmyNet/lemmy/commit/4afff1699d08920b9a9023e81b229d772b894d91
