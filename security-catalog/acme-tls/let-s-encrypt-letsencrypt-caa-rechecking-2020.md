---
id: letsencrypt-caa-rechecking-2020
project: Let's Encrypt / Boulder
category: acme-tls
published: 2020-02-29
severity: unknown
cvss: unknown
affected: 3,048,289 valid certificates (about 2.6 percent of active certificates)
fixed: Fix deployed 2020-02-29 05:22 UTC; revocation began 2020-03-04
class: CAA recheck skipped, mass revocation
relevance: medium
summary: "A Go loop-variable bug made Boulder recheck CAA for one name N times instead of each of N names, and Let's Encrypt announced revocation of about 3 million certificates with a few days of notice."
---

# letsencrypt-caa-rechecking-2020: A Go loop-variable bug made Boulder recheck CAA for one name N times instead of each of N names, and Let's Encrypt announced revocation of about 3 million certificates with a few days of notice.

## What happened
Boulder reuses a validation for 30 days but must recheck CAA if the check is more than 8 hours old. A reference to a loop variable in authz2ModelMapToPB made all authorizations in a map share one identifier, so for an order with several names needing a recheck only one name was checked. Community members reported the symptom and an engineer confirmed the bug on 2020-02-29 03:08 UTC; issuance stopped for about two hours. Revocation was planned from 2020-03-04; 1,706,505 certificates were replaced or revoked by the deadline and more than a million were not expected to be replaced in time. What a client can do: Renew on a signal from the CA rather than only on a fixed schedule: poll ACME Renewal Information (RFC 9773) regularly and be able to replace a certificate within hours of a revocation notice.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. Every `tls.check` (6 hours by default) one instance asks the authority for the certificate's renewal window (RFC 9773, `Acme::ask`), and `acme::renew_at` orders at once when the window has begun, which is how an authority has a certificate replaced before a revocation. Without a window, `acme::renew_without_window` uses two thirds of the certificate's own validity; nothing in nauth assumes 90 days. nauth staples no OCSP response and requests no Must-Staple.

## References
- https://community.letsencrypt.org/t/2020-02-29-caa-rechecking-bug/114591
- https://bugzilla.mozilla.org/show_bug.cgi?id=1619047
