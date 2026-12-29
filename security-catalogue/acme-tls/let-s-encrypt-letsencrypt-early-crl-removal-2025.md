---
id: letsencrypt-early-crl-removal-2025
project: Let's Encrypt / Boulder
category: acme-tls
published: 2025-03-18
severity: unknown
cvss: unknown
affected: 2 revoked certificates dropped from CRLs for about 7 hours on 2025-03-18
fixed: Boulder PR 8071, hotfix release release-2025-03-10a
class: revocation data error
relevance: low
summary: "A missing minus sign made Boulder apply a 24-hour lookback in the wrong direction, so revoked certificates were removed from CRLs before they expired."
---

# letsencrypt-early-crl-removal-2025: A missing minus sign made Boulder apply a 24-hour lookback in the wrong direction, so revoked certificates were removed from CRLs before they expired.

## What happened
A change merged on 2025-01-27 computed the expiresAfter cutoff with the 24-hour lookback applied in the wrong direction, and the flag was flipped in production on 2025-03-12. A staging alert on 2025-03-17 went unacknowledged. On 2025-03-18 the crl-monitor tool reported two revoked certificates dropped early from two CRL partitions, a violation of RFC 5280 that lasted about 7 hours 14 minutes. What a client can do: Revocation at the CA is not a dependable control for a stolen key; limit exposure with short certificate lifetimes and a new key at every renewal.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth requests no Must-Staple extension, staples no OCSP response and never revokes a certificate. It relies on renewal: a new key for every order and the renewal window the authority gives.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1954861
