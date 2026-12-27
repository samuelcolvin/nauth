---
id: acme.sh-issue-3127
project: acme.sh
category: acme-tls
published: 2020-08-21
severity: unknown
cvss: unknown
affected: 2.8.7 (version reported)
fixed: unknown (issue closed 2020-09-24 with a pointer to the wiki page on key modes)
class: private key file permissions
relevance: medium
summary: "Generated certificate and account private keys were written world-readable (0644), or written first and chmod-ed afterwards."
---

# acme.sh-issue-3127: Generated certificate and account private keys were written world-readable (0644), or written first and chmod-ed afterwards.

## What happened
The reporter found that _createkey() left *.key files at 0644, and that _installcert() and _create_account_key() wrote the key into a world-readable file before changing it to 0600. Other commenters noted the domain directory was 0755 and that acme.sh does not check the mode of an existing or symlinked config directory. The maintainer answered that directories acme.sh creates itself are 0700 and that it does not change ones the administrator created, and closed the issue with a link to the wiki.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth writes no key file. The certificate's private key and the ACME account credentials are in `tls/state.json`, each sealed with AES-256-GCM under a key derived from `NAUTH_SECRET` (`crypto::Purpose::Tls`); `certificate_ordered_stored_served_and_renewed` asserts the object holds no `PRIVATE KEY` text. No endpoint or CLI command returns the record, and a directory store is created with mode 0700. What remains is in known-security-issues.md under "The store holds the HTTPS private key": someone with the store and `NAUTH_SECRET` has the key, and the rest of the record is not authenticated.

## References
- https://github.com/acmesh-official/acme.sh/issues/3127
