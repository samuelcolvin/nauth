---
id: GO-2025-4008
project: Go crypto/tls
category: acme-tls
published: 2025-10-29
severity: unknown
cvss: unknown
affected: Go < 1.24.8; 1.25.0 to < 1.25.2
fixed: 1.24.8, 1.25.2
class: attacker-controlled data in ALPN error
relevance: low
summary: "The error from a failed ALPN negotiation contains the unescaped ALPN protocols sent by the client (CVE-2025-58189)."
---

# GO-2025-4008: The error from a failed ALPN negotiation contains the unescaped ALPN protocols sent by the client (CVE-2025-58189).

## What happened
When Conn.Handshake fails during ALPN negotiation, the error text includes the protocol names the client offered, without escaping. A server that logs handshake errors therefore writes attacker-chosen bytes to its log, which allows log injection.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth does not use this library. The class applies to nauth's TLS listener, which is rustls 0.23.49 with its defaults: a handshake in its own task with a timeout of `limits.header_timeout`, no client certificates and no early data.

## References
- https://osv.dev/vulnerability/GO-2025-4008
- https://pkg.go.dev/vuln/GO-2025-4008
