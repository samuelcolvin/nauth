---
id: RUSTSEC-2022-0062, GHSA-fc4h-xcf3-qj5f
project: matrix-sdk
category: admin-api
published: 2022-10-24
severity: unknown
cvss: unknown
affected: matrix-sdk 0.6.0
fixed: "0.6.2"
class: secret in output, arguments or logs
relevance: high
summary: "A tracing span around each request held the user's access token, which the default log format prints with every event."
---

# RUSTSEC-2022-0062: matrix-sdk put the access token in a field of a tracing span

## What happened
matrix-sdk 0.6.0 logged the user's access token when an application sent Matrix requests and wrote logs with tracing-subscriber. The token was in the fields of a tracing span, which the default text output of the fmt module includes.

Mechanism: Any tracing-subscriber output that includes span fields, such as the default text format of the fmt module.

## Relevance to nauth
The admin's private key is written to the key file, or to stdout with `nauth admins add --key-file -`. It is never in an argument, a URL or a request. `KeyFile` has its own `Debug` without the key, and `KeyFile::read` reports only the line and column of a JSON error, and that a key is not valid. `admin::log_change` and `admin::log_failure` record ids. `cli::out` and `cli::err` mask only `NAUTH_SECRET_` values, so a client's secret, a token or a link in a message would be printed. `tokens create`, `links create` and `clients add` without `--private-key` print a new secret by design. `tests/secrets.rs` and `tests/admin_log.rs` check the log. From reading the code. Checked at the commit that gave admins keys, after 24441c6.

## References
- https://rustsec.org/advisories/RUSTSEC-2022-0062.html
- https://github.com/matrix-org/matrix-rust-sdk/issues/1110
