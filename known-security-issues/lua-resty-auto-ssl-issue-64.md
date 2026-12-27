---
id: lua-resty-auto-ssl-issue-64
project: lua-resty-auto-ssl
category: acme-tls
published: 2017-05-06
severity: unknown
cvss: unknown
affected: before 0.10.5 (per the changelog)
fixed: fixed by accident in 0.10.5; 0.11.0 (2017-06-18) reduced debug output further
class: private key in error log
relevance: medium
summary: "When the dehydrated hook failed, nginx's error log received a shell trace that included the certificate's private key and the hook secret."
---

# lua-resty-auto-ssl-issue-64: When the dehydrated hook failed, nginx's error log received a shell trace that included the certificate's private key and the hook secret.

## What happened
On a failed deploy_cert hook the module logged the full command line, including HOOK_SECRET, and the hook script's traced output, in which a cat of privkey.pem expanded the PEM private key into a logged variable assignment. The changelog's Security entry for 0.11.0 says private keys could be logged to nginx's error log when unexpected errors occurred and that further steps were taken to reduce debug output.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `src/acme.rs` logs the host, the certificate's expiry, the directory URL, the account URL (not a secret) and error text from `instant-acme`, never the key PEM, the account credentials or a challenge answer. `TlsState` derives `Debug`, which would print only sealed values. `nauth check` and the setup span list the `[tls]` settings, none of which is a secret. `certificate_ordered_stored_served_and_renewed` in tests/tls.rs captures the log at trace level over two orders and asserts that it has neither the certificate's key nor the account's key.

## References
- https://github.com/auto-ssl/lua-resty-auto-ssl/issues/64
- https://github.com/auto-ssl/lua-resty-auto-ssl/blob/master/CHANGELOG.md
