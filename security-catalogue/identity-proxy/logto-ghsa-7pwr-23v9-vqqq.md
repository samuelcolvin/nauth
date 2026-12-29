---
id: GHSA-7pwr-23v9-vqqq
project: Logto
category: identity-proxy
published: 2026-12-07
severity: high
cvss: 7.2
affected: "@logto/connector-smtp <= 1.5.6; @logto/core <= 1.46.0"
fixed: "@logto/connector-smtp 1.5.7; @logto/core 1.47.0"
class: remote code execution
relevance: low
summary: "Logto SMTP connector passed unvalidated config keys to nodemailer, letting Management API writers switch to sendmail and run any program."
---

# GHSA-7pwr-23v9-vqqq: SMTP connector configuration can start arbitrary processes on the Logto server

## What happened
The SMTP connector checked its configuration against a schema but then passed the original object, including keys the schema did not know, to nodemailer. Nodemailer picks its transport from those keys, so extra keys could select the sendmail transport with an arbitrary program path and arguments. Anyone with Management API write access could run commands on the server.

## Relevance to nauth
nauth sends no email and has no connectors. The general lesson, pass on only the fields that were validated, applies to how config and admin JSON are parsed (src/config.rs, src/admin.rs), but there is no matching sink.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-7pwr-23v9-vqqq
