---
id: posh-acme-pr-713
project: Posh-ACME
category: acme-tls
published: 2026-11-14
severity: unknown
cvss: unknown
affected: before 4.37.0
fixed: 4.37.0 (2026-12-10)
class: secret in debug output
relevance: medium
summary: "Several code paths wrote DNS plugin credentials to the debug stream in clear text."
---

# posh-acme-pr-713: Several code paths wrote DNS plugin credentials to the debug stream in clear text.

## What happened
New-PACertificate logged its order parameters as JSON including the decrypted plugin arguments, so every Submit-Renewal with debug output enabled printed any plugin secret held as a plain string. Set-AltPluginEncryption logged every order's plugin arguments while re-exporting them, and the WEDOS plugin logged credential-derived values. The project's documentation recommends setting DebugPreference to Continue for troubleshooting, so the output ends up in transcripts and pasted issues. The fix logs argument names only.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `src/acme.rs` logs the host, the certificate's expiry, the directory URL, the account URL (not a secret) and error text from `instant-acme`, never the key PEM, the account credentials or a challenge answer. `TlsState` derives `Debug`, which would print only sealed values. `nauth check` and the setup span list the `[tls]` settings, none of which is a secret. `certificate_ordered_stored_served_and_renewed` in tests/tls.rs captures the log at trace level over two orders and asserts that it has neither the certificate's key nor the account's key.

## References
- https://github.com/rmbolger/Posh-ACME/pull/713
- https://github.com/rmbolger/Posh-ACME/blob/main/CHANGELOG.md
