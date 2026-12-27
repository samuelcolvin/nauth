---
id: traefik-acme-json-permissions
project: Traefik
category: acme-tls
published: unknown
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: certificate storage file permissions
relevance: medium
summary: "Traefik refuses to use acme.json, which holds its ACME account and certificates, unless the file mode is 0600, and users repeatedly asked to disable that check."
---

# traefik-acme-json-permissions: Traefik refuses to use acme.json, which holds its ACME account and certificates, unless the file mode is 0600, and users repeatedly asked to disable that check.

## What happened
Traefik aborts the ACME provider with 'permissions 666 for /data/acme.json are too open' when the storage file is more open than 0600 (issue 6972). Users on NFS with a fixed umask, on Kubernetes local storage and on Windows containers, where the mode cannot be kept, asked for an option to skip the check or to have Traefik reset the mode (issues 4234 and 6825). Issue 6825 notes that a permission change on this file can indicate a security breach. The research agent could not confirm every detail of this entry on a page it read.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth writes no key file. The certificate's private key and the ACME account credentials are in `tls/state.json`, each sealed with AES-256-GCM under a key derived from `NAUTH_SECRET` (`crypto::Purpose::Tls`); `certificate_ordered_stored_served_and_renewed` asserts the object holds no `PRIVATE KEY` text. No endpoint or CLI command returns the record, and a directory store is created with mode 0700. What remains is in known-security-issues.md under "The store holds the HTTPS private key": someone with the store and `NAUTH_SECRET` has the key, and the rest of the record is not authenticated.

## References
- https://github.com/traefik/traefik/issues/6972
- https://github.com/traefik/traefik/issues/4234
- https://github.com/traefik/traefik/issues/6825
