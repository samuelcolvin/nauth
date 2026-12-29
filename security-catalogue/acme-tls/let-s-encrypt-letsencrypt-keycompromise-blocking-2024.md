---
id: letsencrypt-keycompromise-blocking-2024
project: Let's Encrypt / Boulder
category: acme-tls
published: 2024-03-21
severity: unknown
cvss: unknown
affected: "keyCompromise revocation requests between 2022-09-21 and 2024-03-20: 18,333 unprocessed requests plus 493 found in archived logs"
fixed: CP/CPS v5.3 published 2024-03-22; keys blocked 2024-03-28 and 2024-04-04
class: compromised key not blocked, policy mismatch
relevance: low
summary: "A feature flag let keyCompromise revocations succeed without blocking the key or revoking other certificates that used it, contrary to Let's Encrypt's CPS."
---

# letsencrypt-keycompromise-blocking-2024: A feature flag let keyCompromise revocations succeed without blocking the key or revoking other certificates that used it, contrary to Let's Encrypt's CPS.

## What happened
A flag enabled on 2022-09-21 let keyCompromise revocations succeed without the key block and cascading revocation the CPS required, on the reasoning that only a request signed by the certificate's own key demonstrates compromise. Let's Encrypt's policy authority found the mismatch during a quarterly review on 2024-03-20. Let's Encrypt changed the CPS, then blocked 18,260 plus 523 keys and revoked 9 unexpired certificates. What a client can do: To report a compromised certificate key, sign the revocation request with that certificate key, not the account key, so the CA blocks the key everywhere.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth requests no Must-Staple extension, staples no OCSP response and never revokes a certificate. It relies on renewal: a new key for every order and the renewal window the authority gives.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1886876
