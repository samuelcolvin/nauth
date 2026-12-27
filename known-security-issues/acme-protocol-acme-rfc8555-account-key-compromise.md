---
id: acme-rfc8555-account-key-compromise
project: ACME protocol (RFC 8555)
category: acme-tls
published: 2019-03
severity: unknown
cvss: unknown
affected: Every ACME account
fixed: Not applicable (protocol property)
class: account key compromise
relevance: medium
summary: "RFC 8555 section 11.1 states that a stolen account key is worse than a stolen certificate key: the holder can issue with existing authorizations, revoke certificates, change contacts and roll the key to lock the owner out."
---

# acme-rfc8555-account-key-compromise: RFC 8555 section 11.1 states that a stolen account key is worse than a stolen certificate key: the holder can issue with existing authorizations, revoke certificates, change contacts and roll the key to lock the owner out.

## What happened
A compromised certificate key lets an attacker impersonate the named hosts until the certificate expires. A compromised account key gives every action the account holder has: issuing certificates using existing authorizations without new validation, revoking existing certificates, changing account information, and changing the account key so the legitimate holder is locked out. The RFC therefore requires a fresh account key for every account creation or rollover, forbids putting an account public key in a certificate, and requires clients and servers to reject a CSR whose key is a known account key. Section 10.1 also notes that a man in the middle on the ACME channel can send a false badSignatureAlgorithm error to downgrade the client's signature algorithm. What a client can do: Store the account key as carefully as the certificate key (encrypted at rest, never logged, never reused as a certificate key), refuse a CSR that uses it, and support deactivating the account and rolling the key if the store is exposed.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. The account credentials are sealed in `tls/state.json` under a key derived from `NAUTH_SECRET`. Someone with the store and the secret can order and revoke as nauth's account; with a CAA `accounturi` record that account is the only one that can issue. Still open: nauth has no command to roll the account key over, and `reset-secret` deletes the record without deactivating the account at the authority.

## References
- https://www.rfc-editor.org/rfc/rfc8555.txt
