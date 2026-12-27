---
id: getssl-issue-314
project: getssl
category: acme-tls
published: 2017-08-05
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: private key file permissions
relevance: medium
summary: "Combined files that hold the private key and certificates were created with default permissions."
---

# getssl-issue-314: Combined files that hold the private key and certificates were created with default permissions.

## What happened
When getssl writes DOMAIN_PEM_LOCATION or DOMAIN_KEY_CERT_LOCATION, the file that contains both the private key and the certificate chain gets the process's default mode, not the restrictive mode used for the .key file. The key can therefore be readable by other users through the combined file. The reporter had a fix pending in a pull request.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth writes no key file. The certificate's private key and the ACME account credentials are in `tls/state.json`, each sealed with AES-256-GCM under a key derived from `NAUTH_SECRET` (`crypto::Purpose::Tls`); `certificate_ordered_stored_served_and_renewed` asserts the object holds no `PRIVATE KEY` text. No endpoint or CLI command returns the record, and a directory store is created with mode 0700. What remains is in known-security-issues.md under "The store holds the HTTPS private key": someone with the store and `NAUTH_SECRET` has the key, and the rest of the record is not authenticated.

## References
- https://github.com/srvrco/getssl/issues/314
