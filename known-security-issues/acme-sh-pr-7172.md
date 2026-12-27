---
id: acme.sh-pr-7172
project: acme.sh (cleverreach deploy hook)
category: acme-tls
published: 2026-08-04
severity: high
cvss: unknown
affected: unknown
fixed: unknown (pull request; merge state not checked)
class: secret in debug log
relevance: medium
summary: "deploy/cleverreach.sh logged the OAuth access token with _debug instead of _secure_debug."
---

# acme.sh-pr-7172: deploy/cleverreach.sh logged the OAuth access token with _debug instead of _secure_debug.

## What happened
A pull request generated from an automated scanner report, which is also the source of the high rating, says deploy/cleverreach.sh line 55 writes OAuth access tokens to the log through the _debug function. acme.sh has a _secure_debug function meant to hide sensitive values, but this hook did not use it, so anyone who can read the log file can read the token.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `src/acme.rs` logs the host, the certificate's expiry, the directory URL, the account URL (not a secret) and error text from `instant-acme`, never the key PEM, the account credentials or a challenge answer. `TlsState` derives `Debug`, which would print only sealed values. `nauth check` and the setup span list the `[tls]` settings, none of which is a secret. `certificate_ordered_stored_served_and_renewed` in tests/tls.rs captures the log at trace level over two orders and asserts that it has neither the certificate's key nor the account's key.

## References
- https://github.com/acmesh-official/acme.sh/pull/7172
