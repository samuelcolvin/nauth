---
id: zerossl-acme-revocations-2021
project: ZeroSSL (ACME CA)
category: acme-tls
published: 2021-06-03
severity: unknown
cvss: unknown
affected: ZeroSSL certificates issued through ACME before 2021-05-21
fixed: Reissue; Caddy staff said Caddy replaces revoked certificates automatically
class: CA-side mass revocation, API outage
relevance: medium
summary: "ZeroSSL's ACME API degraded in early June 2021 and ZeroSSL announced that ACME-issued certificates might be revoked by Sectigo; some were revoked on 2021-06-11."
---

# zerossl-acme-revocations-2021: ZeroSSL's ACME API degraded in early June 2021 and ZeroSSL announced that ACME-issued certificates might be revoked by Sectigo; some were revoked on 2021-06-11.

## What happened
The Caddy community wiki records ACME API outages at ZeroSSL from 2021-06-03 and an announcement that certificates issued through ACME before 2021-05-21 needed to be reissued because Sectigo might revoke them. Some certificates were revoked on 2021-06-11, after which Firefox, which checks OCSP, showed SEC_ERROR_REVOKED_CERTIFICATE while other browsers were slower to react or unaffected. The page does not give the reason for the revocations or the number of certificates. What a client can do: Detect that the served certificate has been revoked and replace it without operator action, and consider a second ACME CA so an outage or mass revocation at one CA does not leave the site without a certificate.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. Every `tls.check` (6 hours by default) one instance asks the authority for the certificate's renewal window (RFC 9773, `Acme::ask`), and `acme::renew_at` orders at once when the window has begun, which is how an authority has a certificate replaced before a revocation. Without a window, `acme::renew_without_window` uses two thirds of the certificate's own validity; nothing in nauth assumes 90 days. nauth staples no OCSP response and requests no Must-Staple.

## References
- https://caddy.community/t/zerossl-acme-api-response-deterioration-information/12670
