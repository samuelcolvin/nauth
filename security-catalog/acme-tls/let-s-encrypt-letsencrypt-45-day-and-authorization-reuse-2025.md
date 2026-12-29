---
id: letsencrypt-45-day-and-authorization-reuse-2025
project: Let's Encrypt / Boulder
category: acme-tls
published: 2025-12-02
severity: unknown
cvss: unknown
affected: All Let's Encrypt subscribers
fixed: tlsserver profile 45 days from 2026-05-13; classic profile 64 days with 10-day reuse from 2027-02-10, then 45 days with 7-hour reuse from 2028-02-16
class: authorization reuse, certificate lifetime
relevance: medium
summary: "Let's Encrypt is cutting certificate lifetime from 90 to 45 days and the period for which a completed validation can be reused from 30 days to 7 hours."
---

# letsencrypt-45-day-and-authorization-reuse-2025: Let's Encrypt is cutting certificate lifetime from 90 to 45 days and the period for which a completed validation can be reused from 30 days to 7 hours.

## What happened
The authorization reuse period is the time during which an account that validated a hostname can obtain further certificates for it without a new challenge; it has been 30 days. The Baseline Requirements now require shorter validity and reuse periods. The default classic profile moves to 64 days with a 10-day reuse period on 2027-02-10 and to 45 days with 7 hours on 2028-02-16. The post tells clients to use ARI, or to renew at about two thirds of the lifetime, and not to hard-code a 60-day interval. What a client can do: Assume every order needs a fresh HTTP-01 challenge and keep the responder available at all times, derive the renewal time from ARI or the certificate's lifetime, and treat an exposed account key as able to issue for recently validated names without any challenge.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. The account credentials are sealed in `tls/state.json` under a key derived from `NAUTH_SECRET`. Someone with the store and the secret can order and revoke as nauth's account; with a CAA `accounturi` record that account is the only one that can issue. Still open: nauth has no command to roll the account key over, and `reset-secret` deletes the record without deactivating the account at the authority.

## References
- https://letsencrypt.org/2025/12/02/from-90-to-45
- https://www.rfc-editor.org/rfc/rfc8555.txt
