---
id: GO-2026-4340
project: Go crypto/tls
category: acme-tls
published: 2026-01-28
severity: unknown
cvss: unknown
affected: Go < 1.24.12; 1.25.0 to < 1.25.6
fixed: 1.24.12, 1.25.6
class: handshake message at wrong encryption level
relevance: low
summary: "TLS 1.3 handshake messages in records that span an encryption level boundary may be processed before the level changes (CVE-2025-61730)."
---

# GO-2026-4340: TLS 1.3 handshake messages in records that span an encryption level boundary may be processed before the level changes (CVE-2025-61730).

## What happened
When several handshake messages are sent in records that span encryption level boundaries, the later messages may be processed before the keys change. A network-local attacker who can inject messages during the handshake can cause minor information disclosure. rustls fixed the same bug as RUSTSEC-2026-0285.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth does not use this library. The class applies to nauth's TLS listener, which is rustls 0.23.49 with its defaults: a handshake in its own task with a timeout of `limits.header_timeout`, no client certificates and no early data.

## References
- https://osv.dev/vulnerability/GO-2026-4340
- https://pkg.go.dev/vuln/GO-2026-4340
