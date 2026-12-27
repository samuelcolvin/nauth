---
id: tls-sni-01-shared-hosting-2018
project: ACME TLS-SNI-01 challenge (certbot apache and nginx plugins, other clients)
category: acme-tls
published: 2018-01-11
severity: unknown
cvss: unknown
affected: clients and CAs using TLS-SNI-01 or TLS-SNI-02
fixed: Let's Encrypt disabled the challenge; certbot 0.21.0 (2018-01-17) switched the apache and nginx plugins to HTTP-01
class: challenge type unsafe on shared hosting
relevance: low
summary: "On shared hosting a customer could answer a TLS-SNI-01 challenge for another customer's domain on the same IP address."
---

# tls-sni-01-shared-hosting-2018: On shared hosting a customer could answer a TLS-SNI-01 challenge for another customer's domain on the same IP address.

## What happened
In TLS-SNI-01 the CA connects to port 443 with an SNI name of the form abc.xyz.acme.invalid and accepts a self-signed certificate that has that name as a SAN. Frans Rosen found that this only proves control of the IP address: on providers that let a user upload a certificate and serve it for any SNI name, a user could pass validation for any domain hosted on the same address. Let's Encrypt concluded that too many shared hosting and infrastructure services violate the assumption behind the method, kept it disabled for new accounts and retired TLS-SNI-01 and TLS-SNI-02.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth implements only `http-01`. It does not offer the `acme-tls/1` ALPN protocol and never asks for a TLS-based challenge, so it cannot be made to answer one.

## References
- https://community.letsencrypt.org/t/2018-01-11-update-regarding-acme-tls-sni-and-shared-hosting-infrastructure/50188
- https://labs.detectify.com/writeups/how-i-exploited-acme-tls-sni-01-issuing-lets-encrypt-ssl-certs-for-any-domain-using-shared-hosting/
- https://github.com/certbot/certbot/blob/main/certbot/CHANGELOG.md
