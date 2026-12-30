---
id: GHSA-m7px-7mj4-gj53
project: Logto
category: identity
published: 2026-11-09
severity: high
cvss: 8.1
affected: "<= 1.45.0"
fixed: "1.46.0"
class: MFA bypass
relevance: low
summary: "Switching a Logto interaction from sign-in to register after identification skipped the second factor."
---

# GHSA-m7px-7mj4-gj53: MFA bypass: switching interaction event SignIn→Register after identification skips second-factor verification

## What happened
Logto kept the identified user when an interaction's event changed from sign-in to registration. The registration path did not require the second factor, so an attacker with a first factor could identify as the victim, switch the event, and finish without MFA. The fix discards the identified user and staged factors when the event changes.

## Relevance to nauth
nauth has no MFA or multi-step interactions; sign-in is a single provider round trip in src/gateway/login.rs. Does not apply.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-m7px-7mj4-gj53
