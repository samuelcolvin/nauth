---
id: GHSA-59v6-83r4-9883
project: Logto
category: identity
published: 2026-12-07
severity: high
cvss: 7.5
affected: "@logto/core <= 1.46.0; @logto/core-kit <= 2.14.0"
fixed: "@logto/core 1.47.0; @logto/core-kit 2.15.0"
class: DoS
relevance: low
summary: "Logto email format regex had cubic matching time, letting one unauthenticated request with a crafted email stall the server."
---

# GHSA-59v6-83r4-9883: Email address validation with super-linear matching time can block the Logto server

## What happened
Logto validated email addresses with a shared pattern in which each `\S+` could also match `@` and `.`. On a value made of many such characters followed by a failing one, matching time grew with the cube of the length. The check ran on the request thread for unauthenticated sign-in, so a few kilobytes could freeze the process for seconds to minutes.

## Relevance to nauth
nauth validates email with a linear scan in `normalize_email()` (src/gateway/manage.rs) and caps length at 254, and the email comes from a verified provider claim rather than a form. Low relevance.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-59v6-83r4-9883
