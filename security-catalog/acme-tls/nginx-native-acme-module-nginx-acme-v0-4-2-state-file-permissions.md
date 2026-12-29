---
id: "nginx-acme v0.4.2: state file permissions"
project: nginx native ACME module (nginx/nginx-acme)
category: acme-tls
published: 2026-11-09
severity: unknown
cvss: unknown
affected: before 0.4.2
fixed: "0.4.2"
class: certificate storage file permissions
relevance: medium
summary: "Before 0.4.2 nginx-acme protected only the state directory, not the state files in it."
---

# nginx-acme v0.4.2: state file permissions: Before 0.4.2 nginx-acme protected only the state directory, not the state files in it.

## What happened
The 0.4.2 release notes say: 'State files are now created with restricted permissions. Previously, only the state directory was protected.' The notes list it as a bug fix and name no advisory or CVE. They do not say which files or which mode.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth writes no key file. The certificate's private key and the ACME account credentials are in `tls/state.json`, each sealed with AES-256-GCM under a key derived from `NAUTH_SECRET` (`crypto::Purpose::Tls`); `certificate_ordered_stored_served_and_renewed` asserts the object holds no `PRIVATE KEY` text. No endpoint or CLI command returns the record, and a directory store is created with mode 0700. What remains is in known-security-issues.md under "The store holds the HTTPS private key": someone with the store and `NAUTH_SECRET` has the key, and the rest of the record is not authenticated.

## References
- https://github.com/nginx/nginx-acme/releases/tag/v0.4.2
- https://github.com/nginx/nginx-acme/blob/main/CHANGELOG.md
