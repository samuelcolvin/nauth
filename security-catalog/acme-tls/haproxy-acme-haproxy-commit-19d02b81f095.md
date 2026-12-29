---
id: haproxy commit 19d02b81f095
project: HAProxy ACME
category: acme-tls
published: 2026-08-06
severity: low
cvss: unknown
affected: since 3.2
fixed: commit 19d02b81f0952b65ebdbb8919501d2e5d6956765, marked for backport to 3.2
class: account key file permissions
relevance: medium
summary: "HAProxy wrote a newly generated ACME account key with the process umask, usually leaving it world readable at 0644."
---

# haproxy commit 19d02b81f095: HAProxy wrote a newly generated ACME account key with the process umask, usually leaving it world readable at 0644.

## What happened
When no account key exists, HAProxy generates one and writes it through BIO_new_file(), which applies the process umask. With umask 022 the unencrypted private key is created as 0644. Any local user who reads it can authenticate to the CA as that ACME account, deactivate it, or act on the orders and revocations for its validated domains. The fix sets the file to 0600 before anything is written. The low severity is the commit's own BUG/MINOR label.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth writes no key file. The certificate's private key and the ACME account credentials are in `tls/state.json`, each sealed with AES-256-GCM under a key derived from `NAUTH_SECRET` (`crypto::Purpose::Tls`); `certificate_ordered_stored_served_and_renewed` asserts the object holds no `PRIVATE KEY` text. No endpoint or CLI command returns the record, and a directory store is created with mode 0700. What remains is in known-security-issues.md under "The store holds the HTTPS private key": someone with the store and `NAUTH_SECRET` has the key, and the rest of the record is not authenticated.

## References
- https://github.com/haproxy/haproxy/commit/19d02b81f0952b65ebdbb8919501d2e5d6956765
