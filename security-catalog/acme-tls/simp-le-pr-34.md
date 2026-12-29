---
id: simp_le-pr-34
project: simp_le (kuba/simp_le)
category: acme-tls
published: 2015-12-05
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown (pull request; merge state not checked)
class: private key file permissions
relevance: medium
summary: "Key files written by simp_le could be world-readable."
---

# simp_le-pr-34: Key files written by simp_le could be world-readable.

## What happened
The pull request 'Set tight permissions for key files' states its purpose as ensuring that key files are not world-readable, and adds a temporary umask around the writes with a test run under umask 022. It references issue 29 as the report it fixes.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth writes no key file. The certificate's private key and the ACME account credentials are in `tls/state.json`, each sealed with AES-256-GCM under a key derived from `NAUTH_SECRET` (`crypto::Purpose::Tls`); `certificate_ordered_stored_served_and_renewed` asserts the object holds no `PRIVATE KEY` text. No endpoint or CLI command returns the record, and a directory store is created with mode 0700. What remains is in known-security-issues.md under "The store holds the HTTPS private key": someone with the store and `NAUTH_SECRET` has the key, and the rest of the record is not authenticated.

## References
- https://github.com/kuba/simp_le/pull/34
