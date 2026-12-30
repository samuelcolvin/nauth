---
id: GHSA-prh4-vhfh-24mj
project: Harbor
category: admin-api
published: 2026-03-25
severity: medium
cvss: unknown
affected: "> 2.13.0, < 2.14.3"
fixed: "2.15.0, 2.14.3, 2.13.5"
class: secret in output, arguments or logs
relevance: high
summary: "A configuration change put its whole payload in the audit log, with the LDAP password and OIDC client secret unredacted."
---

# GHSA-prh4-vhfh-24mj: Harbor wrote the OIDC client secret to the audit log when the configuration changed

## What happened
Harbor wrote the payload of a configuration change to its audit log. The LDAP search password and the OIDC client secret in that payload were not redacted.

Mechanism: The audit event for a configuration update contains ldap_search_password and oidc_client_secret.

## Relevance to nauth
The admin's private key is written to the key file, or to stdout with `nauth admins add --key-file -`. It is never in an argument, a URL or a request. `KeyFile` has its own `Debug` without the key, and `KeyFile::read` reports only the line and column of a JSON error, and that a key is not valid. `admin::log_change` and `admin::log_failure` record ids. `cli::out` and `cli::err` mask only `NAUTH_SECRET_` values, so a client's secret, a token or a link in a message would be printed. `tokens create`, `links create` and `clients add` without `--private-key` print a new secret by design. `tests/secrets.rs` and `tests/admin_log.rs` check the log. From reading the code. Checked at the commit that gave admins keys, after 24441c6.

## References
- https://github.com/goharbor/harbor/security/advisories/GHSA-prh4-vhfh-24mj
- https://github.com/goharbor/harbor/commit/85e756486fc19333c5c300d7ac273e1580dc9350
