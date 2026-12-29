---
id: acme-revocation-authority-lets-encrypt
project: Let's Encrypt / Boulder
category: acme-tls
published: unknown
severity: unknown
cvss: unknown
affected: Every Let's Encrypt certificate
fixed: Not applicable (documented behaviour; page last updated 2025-07-31)
class: who may revoke a certificate
relevance: medium
summary: "A Let's Encrypt certificate can be revoked by the account that issued it, by another account that proves control of every name in it, or by a request signed with its private key."
---

# acme-revocation-authority-lets-encrypt: A Let's Encrypt certificate can be revoked by the account that issued it, by another account that proves control of every name in it, or by a request signed with its private key.

## What happened
The documentation lists three ways to revoke: with the issuing account, with a different account after it proves control of all domain names in the certificate using DNS or HTTP validation, or with a request signed by the certificate's private key. A request signed with the certificate key may be recorded with reason keyCompromise. So anyone who can answer HTTP-01 for the hostnames, as well as anyone who holds the account key or the certificate key, can revoke the site's certificate. What a client can do: Detect revocation of the certificate in use and renew at once, and protect the account key, the certificate key and control of port 80 equally, since each is enough to revoke.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. The account credentials are sealed in `tls/state.json` under a key derived from `NAUTH_SECRET`. Someone with the store and the secret can order and revoke as nauth's account; with a CAA `accounturi` record that account is the only one that can issue. Still open: nauth has no command to roll the account key over, and `reset-secret` deletes the record without deactivating the account at the authority.

## References
- https://letsencrypt.org/docs/revoking/
