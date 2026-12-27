---
id: acme-ari-rfc9773
project: ACME protocol (RFC 9773)
category: acme-tls
published: 2023-03-23
severity: unknown
cvss: unknown
affected: ACME clients that renew on a fixed schedule
fixed: ARI announced live at Let's Encrypt 2023-03-23; RFC 9773 published June 2025
class: renewal signalling for mass revocation
relevance: medium
summary: "ACME Renewal Information lets the CA tell each client when to renew a certificate, so certificates can be replaced before a revocation takes effect."
---

# acme-ari-rfc9773: ACME Renewal Information lets the CA tell each client when to renew a certificate, so certificates can be replaced before a revocation takes effect.

## What happened
The server publishes a renewalInfo resource per certificate, addressed by the base64url Authority Key Identifier and serial number and fetched with an unauthenticated GET. The response gives a suggestedWindow and optionally an explanationURL; the client renews at a random time inside the window and follows Retry-After for polling. A new order can name the certificate it replaces in the replaces field, and the server answers 409 alreadyReplaced if it was already replaced. Let's Encrypt exempts ARI renewals from all rate limits. The RFC notes that clock skew can make a client misbehave. What a client can do: Implement ARI: poll renewalInfo at the interval the server gives, renew inside the suggested window, send replaces, and fall back to renewing at about two thirds of the lifetime when ARI is unavailable.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. Every `tls.check` (6 hours by default) one instance asks the authority for the certificate's renewal window (RFC 9773, `Acme::ask`), and `acme::renew_at` orders at once when the window has begun, which is how an authority has a certificate replaced before a revocation. Without a window, `acme::renew_without_window` uses two thirds of the certificate's own validity; nothing in nauth assumes 90 days. nauth staples no OCSP response and requests no Must-Staple.

## References
- https://www.rfc-editor.org/rfc/rfc9773.html
- https://letsencrypt.org/2023/03/23/improving-resliiency-and-reliability-with-ari/
- https://letsencrypt.org/docs/rate-limits/
