---
id: trustasia-litessl-acme-authorization-reuse-2026
project: TrustAsia LiteSSL (ACME CA)
category: acme-tls
published: 2026-01-21
severity: unknown
cvss: unknown
affected: 143 DV certificates issued by the free LiteSSL ACME service between 2026-01-03 and 2026-01-21
fixed: Service suspended 2026-01-21; code fix enforcing account isolation; all valid authorizations revoked
class: authorization reuse across accounts
relevance: medium
summary: "A TrustAsia release stopped filtering stored domain validations by ACME account, so one account could obtain certificates using another account's validation."
---

# trustasia-litessl-acme-authorization-reuse-2026: A TrustAsia release stopped filtering stored domain validations by ACME account, so one account could obtain certificates using another account's validation.

## What happened
A release deployed on 2025-12-29 no longer required the ACME account ID when retrieving domain validation records, so records from account A were reused for account B. The method relayed on the Mozilla list was to obtain a wildcard certificate through DNS-01 for a domain of your own and then send an ACME request for a domain taken from the issued list. TrustAsia received the report on 2026-01-21, suspended the ACME service the same day, and revoked the affected certificates. RFC 8555 section 10 names this as its second security goal: an account's authorizations must not be used by another account. What a client can do: Restrict issuance with CAA to the CA and account the deployment uses, because a flaw at any other CA that CAA permits is enough to get a certificate for the name.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. The account credentials are sealed in `tls/state.json` under a key derived from `NAUTH_SECRET`. Someone with the store and the secret can order and revoke as nauth's account; with a CAA `accounturi` record that account is the only one that can issue. Still open: nauth has no command to roll the account key over, and `reset-secret` deletes the record without deactivating the account at the authority.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=2011713
- https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/EiuXvY3m_gU/m/BSEzPfNaFwAJ
