---
id: letsencrypt-tls-sni-01-2018
project: Let's Encrypt / Boulder
category: acme-tls
published: 2018-01-10
severity: unknown
cvss: unknown
affected: TLS-SNI-01 and TLS-SNI-02 validation on shared hosting where users can upload certificates for arbitrary names (Heroku and AWS CloudFront were demonstrated)
fixed: TLS-SNI-01 disabled within hours of the report, then kept only for renewals and listed providers; removed in production on 2019-03-13
class: domain validation bypass on shared hosting
relevance: low
summary: "On hosts where many customers share one IP address and may upload certificates for any name, an attacker could answer the TLS-SNI-01 challenge for another customer's domain."
---

# letsencrypt-tls-sni-01-2018: On hosts where many customers share one IP address and may upload certificates for any name, an attacker could answer the TLS-SNI-01 challenge for another customer's domain.

## What happened
Frans Rosen of Detectify reported on 2018-01-09 (Pacific) that TLS-SNI-01 used the validated domain only to find the IP address to connect to. The CA then connected with an SNI name under .acme.invalid and accepted a self-signed certificate containing that name. On Heroku and CloudFront an attacker could add the .acme.invalid hostname to their own app and upload the matching certificate, so the shared front end answered the challenge for a victim domain that pointed at the same IP. Let's Encrypt disabled the method within hours, later allowed it only for renewals and a provider allow-list, and ended it on 2019-03-13; TLS-ALPN-01 replaced it. What a client can do: Implement only HTTP-01, DNS-01 or TLS-ALPN-01, and when hosting several tenants behind one address never let one tenant register or answer for a hostname that validation uses for another.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth implements only `http-01`. It does not offer the `acme-tls/1` ALPN protocol and never asks for a TLS-based challenge, so it cannot be made to answer one.

## References
- https://community.letsencrypt.org/t/2018-01-09-issue-with-tls-sni-01-and-shared-hosting-infrastructure/49996
- https://detectify.com/blog/labs/writeups/how-i-exploited-acme-tls-sni-01-issuing-lets-encrypt-ssl-certs-for-any-domain-using-shared-hosting
- https://community.letsencrypt.org/t/2018-01-11-update-regarding-acme-tls-sni-and-shared-hosting-infrastructure/50188
