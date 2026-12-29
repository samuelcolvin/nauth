---
id: GHSA-f78f-ghjf-hrx2
project: Logto
category: identity-proxy
published: 2026-11-09
severity: high
cvss: 8.1
affected: "<= 1.45.0"
fixed: "1.46.0"
class: MFA bypass
relevance: low
summary: "Logto skipped mandatory MFA when any verified enterprise-SSO or passkey record was present, even if not bound to the identified user."
---

# GHSA-f78f-ghjf-hrx2: MFA bypass: a verified enterprise-SSO or sign-in-passkey verification record not bound to the identified user skips the mandatory second factor

## What happened
Logto exempted a sign-in from its second-factor requirement whenever the interaction held a verified enterprise SSO or sign-in passkey record, without checking that the record belonged to the user being signed in. An attacker with a victim's password could add their own verified record to the interaction and finish without the victim's second factor. The same gap skipped mandatory MFA enrolment.

## Relevance to nauth
nauth has no MFA, passkeys or multi-step interactions. Does not apply.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-f78f-ghjf-hrx2
