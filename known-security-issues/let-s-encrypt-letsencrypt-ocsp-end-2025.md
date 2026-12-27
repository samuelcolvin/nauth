---
id: letsencrypt-ocsp-end-2025
project: Let's Encrypt / Boulder
category: acme-tls
published: 2024-12-05
severity: unknown
cvss: unknown
affected: Clients requesting OCSP Must-Staple, and servers that staple OCSP responses
fixed: Must-Staple requests fail from 2025-01-30 unless the account used it before, and for all from 2025-05-07; OCSP URLs removed from certificates 2025-05-07; responders off 2025-08-06
class: revocation infrastructure change
relevance: low
summary: "Let's Encrypt ended OCSP in 2025 and publishes revocation through CRLs, because OCSP tells the CA which site a visitor's IP address is connecting to."
---

# letsencrypt-ocsp-end-2025: Let's Encrypt ended OCSP in 2025 and publishes revocation through CRLs, because OCSP tells the CA which site a visitor's IP address is connecting to.

## What happened
Let's Encrypt announced its intent on 2024-07-23 and the dates on 2024-12-05. From 2025-05-07 certificates carry CRL URLs and no OCSP URL and every request containing the Must-Staple extension fails; the responders were scheduled to be turned off on 2025-08-06. The stated reason is privacy: an OCSP request reveals to the CA which website a given IP address is visiting. The earlier post notes that most OCSP implementations fail open. What a client can do: Never put the Must-Staple extension in a CSR and do not build OCSP stapling; rely on short lifetimes and prompt renewal.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth requests no Must-Staple extension, staples no OCSP response and never revokes a certificate. It relies on renewal: a new key for every order and the renewal window the authority gives.

## References
- https://letsencrypt.org/2024/12/05/ending-ocsp/
- https://letsencrypt.org/2024/07/23/replacing-ocsp-with-crls/
