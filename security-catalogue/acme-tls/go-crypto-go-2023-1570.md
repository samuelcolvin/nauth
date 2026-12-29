---
id: GO-2023-1570
project: Go crypto/tls
category: acme-tls
published: 2023-02-16
severity: unknown
cvss: unknown
affected: Go < 1.19.6; 1.20.0 to < 1.20.1
fixed: 1.19.6, 1.20.1
class: panic on large handshake record
relevance: low
summary: "Large TLS handshake records make the peer panic when it constructs its response (CVE-2022-41724)."
---

# GO-2023-1570: Large TLS handshake records make the peer panic when it constructs its response (CVE-2022-41724).

## What happened
Both clients and servers can send large handshake records that make the other side panic while building responses. Affected are all TLS 1.3 clients, TLS 1.2 clients that enable session resumption, and TLS 1.3 servers that request client certificates (ClientAuth >= RequestClientCert).

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth does not use this library. The class applies to nauth's TLS listener, which is rustls 0.23.49 with its defaults: a handshake in its own task with a timeout of `limits.header_timeout`, no client certificates and no early data.

## References
- https://osv.dev/vulnerability/GO-2023-1570
- https://pkg.go.dev/vuln/GO-2023-1570
