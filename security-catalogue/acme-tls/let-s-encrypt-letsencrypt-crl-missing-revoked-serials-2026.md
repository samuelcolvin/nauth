---
id: letsencrypt-crl-missing-revoked-serials-2026
project: Let's Encrypt / Boulder
category: acme-tls
published: 2026-06-03
severity: unknown
cvss: unknown
affected: 2,791 revoked certificates missing from CRLs between 06:30 and 11:28 UTC on 2026-06-03
fixed: unknown
class: revocation data error, stale database replica
relevance: low
summary: "Stalled database replicas that reported no lag made Let's Encrypt publish CRLs that omitted recently revoked certificates."
---

# letsencrypt-crl-missing-revoked-serials-2026: Stalled database replicas that reported no lag made Let's Encrypt publish CRLs that omitted recently revoked certificates.

## What happened
Network packet loss stalled replication on some MariaDB read replicas, but the Seconds_Behind_Master metric reported 0 for them, so ProxySQL kept reading stale data. The crl-updater therefore produced CRLs that omitted recently revoked serials: 2,791 certificates across 6,295 incorrect removal events. The crl-storer had no guardrail to check that a removed serial had expired. Let's Encrypt's own crl-monitor raised the alert; related incidents were filed in 2022 and 2025. What a client can do: Do not rely on CRLs to stop use of a stolen key; rotate the key and prefer shorter-lived certificates.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth requests no Must-Staple extension, staples no OCSP response and never revokes a certificate. It relies on renewal: a new key for every order and the renewal window the authority gives.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=2044788
