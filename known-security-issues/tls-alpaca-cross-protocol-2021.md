---
id: alpaca-cross-protocol-2021
project: TLS (application layer protocol confusion)
category: acme-tls
published: 2021-06-09
severity: unknown
cvss: unknown
affected: TLS servers for different protocols (HTTPS, SMTP, IMAP, POP3, FTP) that share multi-domain or wildcard certificates; about 1.4 million web servers were found generally vulnerable
fixed: Use the ALPN and SNI extensions; vendor changes include nginx 1.21.0, Sendmail 8.17, Courier 5.1.0, vsftpd 3.0.4
class: cross-protocol attack
relevance: low
summary: "ALPACA redirects a browser's HTTPS connection to another TLS service that presents a certificate valid for the same name, because TLS does not protect the TCP endpoint address."
---

# alpaca-cross-protocol-2021: ALPACA redirects a browser's HTTPS connection to another TLS service that presents a certificate valid for the same name, because TLS does not protect the TCP endpoint address.

## What happened
Brinkmann, Dresen, Merget, Poddebniak, Mueller, Somorovsky, Schwenk and Schinzel disclosed on 2021-06-09 that an attacker can redirect HTTPS traffic to an SMTP, IMAP, POP3 or FTP server whose certificate covers the same hostname, as multi-domain and wildcard certificates often do. The attack types are upload, download and reflection. About 114,000 web servers could be attacked through an exploitable application server. The countermeasure is use of the ALPN and SNI extensions. What a client can do: Request a certificate only for the exact hostnames the proxy serves, do not share that key or certificate with other services, and when terminating TLS reject an unknown SNI and negotiate ALPN strictly.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth offers `h2` and `http/1.1` by ALPN and does not refuse a client that sends none. The name has one service, nauth, on ports 443 and 80, so there is no second protocol on the certificate to confuse it with. `acme-tls/1` is not offered.

## References
- https://alpaca-attack.com/
