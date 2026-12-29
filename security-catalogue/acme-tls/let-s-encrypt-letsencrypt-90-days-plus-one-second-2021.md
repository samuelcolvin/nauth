---
id: letsencrypt-90-days-plus-one-second-2021
project: Let's Encrypt / Boulder
category: acme-tls
published: 2021-06-09
severity: unknown
cvss: unknown
affected: About 185 million unexpired certificates
fixed: Fix deployed 2021-06-09 04:41 UTC
class: validity period off by one
relevance: medium
summary: "Boulder set notAfter exactly 2160 hours after notBefore, which under RFC 5280's inclusive rule is 90 days plus one second, against a CPS that said 90 days."
---

# letsencrypt-90-days-plus-one-second-2021: Boulder set notAfter exactly 2160 hours after notBefore, which under RFC 5280's inclusive rule is 90 days plus one second, against a CPS that said 90 days.

## What happened
Jesper Kristensen reported on 2021-06-08 that Let's Encrypt certificates were valid for one second longer than the 90 days its CPS stated, because RFC 5280 defines the validity period as inclusive. Boulder set notBefore one hour before issuance and added 2160 hours for notAfter. About 185 million unexpired certificates were affected, and a separate bug covered the decision not to revoke them. The new lifetime is 7,775,999 seconds between the two fields. What a client can do: Compute renewal time from each certificate's own notBefore and notAfter, or from ARI, and never from an assumed lifetime constant.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. Every `tls.check` (6 hours by default) one instance asks the authority for the certificate's renewal window (RFC 9773, `Acme::ask`), and `acme::renew_at` orders at once when the window has begun, which is how an authority has a certificate replaced before a revocation. Without a window, `acme::renew_without_window` uses two thirds of the certificate's own validity; nothing in nauth assumes 90 days. nauth staples no OCSP response and requests no Must-Staple.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1715455
