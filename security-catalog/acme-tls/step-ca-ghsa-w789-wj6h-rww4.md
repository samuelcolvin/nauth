---
id: GHSA-w789-wj6h-rww4
project: step-ca (smallstep/certificates)
category: acme-tls
published: 2026-12-22
severity: high
cvss: 7.5
affected: step-ca >= 0.13.0, <= 0.30.2
fixed: v0.31.0
class: ACME server SSRF and memory exhaustion in http-01 validation
relevance: low
summary: "step-ca read the whole http-01 response body without a size limit and followed up to 10 redirects to any host, port or HTTPS endpoint without verifying certificates."
---

# GHSA-w789-wj6h-rww4: step-ca read the whole http-01 response body without a size limit and followed up to 10 redirects to any host, port or HTTPS endpoint without verifying certificates.

## What happened
When validating http-01 the CA read the entire challenge response body with no size limit, bounded only by a 30-second request timeout, which enabled memory exhaustion. It also followed up to 10 redirects to arbitrary hosts, ports and HTTPS endpoints without certificate verification, enabling blind server-side request forgery through GET requests. Version 0.31.0 caps body reads and blocks connections to link-local and known cloud metadata endpoints, including IPv4-mapped and NAT64 forms, for tls-alpn-01 too. The advisory lists no CVE. What a client can do: The same limits apply in the client: cap the size of every response read from the ACME server and do not follow redirects from it to other hosts.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth is an ACME client only: it validates nothing for anyone and issues nothing. The finding matters to nauth as a statement about how far to trust a certificate authority, and nauth checks the certificate it is sent (`acme::check_issued`).

## References
- https://github.com/smallstep/certificates/security/advisories/GHSA-w789-wj6h-rww4
