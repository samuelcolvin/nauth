---
id: win-acme-issue-2227
project: win-acme
category: acme-tls
published: 2022-10-17
severity: unknown
cvss: unknown
affected: before 2.1.23
fixed: "2.1.23"
class: private key storage readable by local users
relevance: medium
summary: "Cached private keys in the ProgramData win-acme directory were protected only by DPAPI encryption, which any local user can ask to decrypt."
---

# win-acme-issue-2227: Cached private keys in the ProgramData win-acme directory were protected only by DPAPI encryption, which any local user can ask to decrypt.

## What happened
A user reported that win-acme stores private keys under its ProgramData directory, which ordinary users can read. The maintainer answered that the files are encrypted, and the reporter noted that any unprivileged user can call DPAPI to decrypt them. The maintainer agreed to add defense in depth: release 2.1.23 changes the ACL of existing and new configuration, log and cache folders to exclude the Users group.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth writes no key file. The certificate's private key and the ACME account credentials are in `tls/state.json`, each sealed with AES-256-GCM under a key derived from `NAUTH_SECRET` (`crypto::Purpose::Tls`); `certificate_ordered_stored_served_and_renewed` asserts the object holds no `PRIVATE KEY` text. No endpoint or CLI command returns the record, and a directory store is created with mode 0700. What remains is in known-security-issues.md under "The store holds the HTTPS private key": someone with the store and `NAUTH_SECRET` has the key, and the rest of the record is not authenticated.

## References
- https://github.com/win-acme/win-acme/issues/2227
