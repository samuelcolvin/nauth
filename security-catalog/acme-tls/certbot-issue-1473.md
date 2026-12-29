---
id: certbot-issue-1473
project: certbot
category: acme-tls
published: 2015-11-12
severity: unknown
cvss: unknown
affected: before 0.29.0
fixed: 0.29.0 (2018-12-05)
class: private key file permissions
relevance: medium
summary: "Private keys in /etc/letsencrypt/archive/<domain>/privkeyN.pem were created with mode 0644."
---

# certbot-issue-1473: Private keys in /etc/letsencrypt/archive/<domain>/privkeyN.pem were created with mode 0644.

## What happened
Issue 1473 (and its duplicate 1821) reported that private key files were world-readable by mode. The developers pointed out that /etc/letsencrypt/archive itself is 0700, so an unprivileged user cannot reach the files, which leaves the key protected only by the directory. Certbot 0.29.0 changed new lineages to create private keys as 0600 and made renewal preserve the group mode and gid of the previous key.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth writes no key file. The certificate's private key and the ACME account credentials are in `tls/state.json`, each sealed with AES-256-GCM under a key derived from `NAUTH_SECRET` (`crypto::Purpose::Tls`); `certificate_ordered_stored_served_and_renewed` asserts the object holds no `PRIVATE KEY` text. No endpoint or CLI command returns the record, and a directory store is created with mode 0700. What remains is in known-security-issues.md under "The store holds the HTTPS private key": someone with the store and `NAUTH_SECRET` has the key, and the rest of the record is not authenticated.

## References
- https://github.com/certbot/certbot/issues/1473
- https://github.com/certbot/certbot/issues/1821
- https://github.com/certbot/certbot/blob/main/certbot/CHANGELOG.md
