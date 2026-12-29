---
id: letsencrypt-six-day-certificates-2025
project: Let's Encrypt / Boulder
category: acme-tls
published: 2025-01-16
severity: unknown
cvss: unknown
affected: Clients that opt in to short-lived certificates or request IP address certificates
fixed: Generally available as of 2026-01-15 per the post's update note
class: short-lived certificates
relevance: medium
summary: "Let's Encrypt offers six-day certificates that carry no OCSP or CRL URL, and certificates for IP addresses that can be validated only with http-01 or tls-alpn-01."
---

# letsencrypt-six-day-certificates-2025: Let's Encrypt offers six-day certificates that carry no OCSP or CRL URL, and certificates for IP addresses that can be validated only with http-01 or tls-alpn-01.

## What happened
Six-day certificates omit OCSP and CRL URLs. IP address identifiers can be validated only with http-01 and tls-alpn-01, not dns-01, and CAA cannot be checked for IP addresses. The post says subscribers should have reliable automated renewal before choosing this option; ordinary certificates last 90 days. What a client can do: If six-day certificates are supported, renewal must run several times a day, tolerate a CA outage, and alert well before expiry; keep the previous certificate in use until the new one is stored and verified.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. Every `tls.check` (6 hours by default) one instance asks the authority for the certificate's renewal window (RFC 9773, `Acme::ask`), and `acme::renew_at` orders at once when the window has begun, which is how an authority has a certificate replaced before a revocation. Without a window, `acme::renew_without_window` uses two thirds of the certificate's own validity; nothing in nauth assumes 90 days. nauth staples no OCSP response and requests no Must-Staple.

## References
- https://letsencrypt.org/2025/01/16/6-day-and-ip-certs/
