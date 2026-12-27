---
id: letsencrypt-tls-sni-01-shared-hosting-2018
project: Let's Encrypt Boulder / ACME TLS-SNI-01 challenge
category: acme-tls
published: 2018-01-10
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: challenge type broken by shared hosting
relevance: low
summary: "On shared hosting where users can upload certificates for arbitrary names, an attacker could pass TLS-SNI-01 for another customer's domain on the same IP address."
---

# letsencrypt-tls-sni-01-shared-hosting-2018: On shared hosting where users can upload certificates for arbitrary names, an attacker could pass TLS-SNI-01 for another customer's domain on the same IP address.

## What happened
In TLS-SNI-01 the CA connects to the domain's IP address, sends a .acme.invalid name in SNI and expects a self-signed certificate containing it. Frans Rosén reported on 2018-01-09 that at least two large hosting providers put many users on one IP address and let them upload certificates for any name without proof of control. An attacker on the same provider uploads the challenge certificate, the provider serves it to the CA, and the CA authorizes the attacker for the victim's domain. Let's Encrypt disabled TLS-SNI-01 and said the issue applies equally to TLS-SNI-02. The research agent could not confirm every detail of this entry on a page it read.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth implements only `http-01`. It does not offer the `acme-tls/1` ALPN protocol and never asks for a TLS-based challenge, so it cannot be made to answer one.

## References
- https://community.letsencrypt.org/t/2018-01-09-issue-with-tls-sni-01-and-shared-hosting-infrastructure/49996
