---
id: "lua-resty-auto-ssl 0.11.0: private keys in error log"
project: OpenResty lua-resty-auto-ssl
category: acme-tls
published: 2017-06-18
severity: unknown
cvss: unknown
affected: before 0.10.5
fixed: 0.10.5, with further hardening in 0.11.0
class: private key written to the log
relevance: medium
summary: "Certificate private keys could be written to nginx's error log when an unexpected error occurred."
---

# lua-resty-auto-ssl 0.11.0: private keys in error log: Certificate private keys could be written to nginx's error log when an unexpected error occurred.

## What happened
The 0.11.0 changelog has a Security entry: 'Fix possibility of certificate private keys being logged to nginx's error log when unexpected errors occur'. It adds that the leak had in fact been fixed since 0.10.5 by accident, and that 0.11.0 reduces debug output further. The entry refers to issue 64.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `src/acme.rs` logs the host, the certificate's expiry, the directory URL, the account URL (not a secret) and error text from `instant-acme`, never the key PEM, the account credentials or a challenge answer. `TlsState` derives `Debug`, which would print only sealed values. `nauth check` and the setup span list the `[tls]` settings, none of which is a secret. `certificate_ordered_stored_served_and_renewed` in tests/tls.rs captures the log at trace level over two orders and asserts that it has neither the certificate's key nor the account's key.

## References
- https://github.com/auto-ssl/lua-resty-auto-ssl/blob/master/CHANGELOG.md
