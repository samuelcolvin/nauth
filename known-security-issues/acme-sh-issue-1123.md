---
id: acme.sh-issue-1123
project: acme.sh
category: acme-tls
published: 2017-11-28
severity: unknown
cvss: unknown
affected: master at 2017-11-28
fixed: unknown (closed 2017-12-12; the maintainer treated it as intended behaviour)
class: private key file permissions
relevance: medium
summary: "Installing a key with --key-file copied it to the destination with world-readable permissions."
---

# acme.sh-issue-1123: Installing a key with --key-file copied it to the destination with world-readable permissions.

## What happened
A user reported that --key-file copies the private key to its install location readable by every user. The maintainer replied that no default mode suits every server (for example ones that read the key as www-data), that acme.sh must work out of the box, and that users who care can change the mode themselves. The reporter pointed out that the protection of the 0700 source directory is lost once the key is copied elsewhere.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth writes no key file. The certificate's private key and the ACME account credentials are in `tls/state.json`, each sealed with AES-256-GCM under a key derived from `NAUTH_SECRET` (`crypto::Purpose::Tls`); `certificate_ordered_stored_served_and_renewed` asserts the object holds no `PRIVATE KEY` text. No endpoint or CLI command returns the record, and a directory store is created with mode 0700. What remains is in known-security-issues.md under "The store holds the HTTPS private key": someone with the store and `NAUTH_SECRET` has the key, and the rest of the record is not authenticated.

## References
- https://github.com/acmesh-official/acme.sh/issues/1123
