---
id: GO-2025-4175
project: Go crypto/x509
category: acme-tls
published: 2025-12-02
severity: unknown
cvss: unknown
affected: Go < 1.24.11; 1.25.0 to < 1.25.5
fixed: 1.24.11, 1.25.5
class: name constraint bypass by wildcard
relevance: low
summary: "An excluded DNS subdomain constraint does not restrict a wildcard SAN in the leaf certificate (CVE-2025-61727)."
---

# GO-2025-4175: An excluded DNS subdomain constraint does not restrict a wildcard SAN in the leaf certificate (CVE-2025-61727).

## What happened
A constraint that excludes test.example.com does not stop a leaf certificate from claiming *.example.com, which covers the excluded name. rustls-webpki fixed the corresponding permitted-subtree case as RUSTSEC-2026-0099.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. As a server nauth verifies no client certificate. As a client, for the authority, Google and GitHub, it verifies through `rustls-platform-verifier`, which is the operating system's verifier, and `deny.toml` bans `webpki-roots`. The finding is a reason to keep `cargo deny check advisories` in `make lint`.

## References
- https://osv.dev/vulnerability/GO-2025-4175
- https://pkg.go.dev/vuln/GO-2025-4175
