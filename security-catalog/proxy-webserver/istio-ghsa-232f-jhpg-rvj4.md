---
id: GHSA-232f-jhpg-rvj4
project: Istio
category: proxy-webserver
published: 2026-12-17
severity: high
cvss: 8.2
affected: ">= 1.30.0, < 1.30.10; >= 1.31.0, < 1.31.6; >= 1.32.0, < 1.32.2"
fixed: 1.30.10, 1.31.6, 1.32.2
class: certificate parsing / identity impersonation
relevance: low
summary: "ztunnel decoded mis-encoded SubjectAltName entries that Go x509 ignores, letting a workload with an externally signed certificate authenticate as a hidden second SPIFFE identity"
---

# GHSA-232f-jhpg-rvj4: Ambient workload identity impersonation via a mis-encoded SAN when using an external certificate signer

## What happened
ztunnel accepted SAN entries that were not encoded as context-specific primitive values. A certificate carrying its legitimate URI SAN plus a second SPIFFE URI encoded as a constructed element looked like it had one identity to Go x509 and to istio-csr CSR authorization, while ztunnel decoded both and used the smuggled one. It is only reachable with an external CA or RA that copies SANs from the CSR. It is the ztunnel counterpart of CVE-2026-145366.

## Relevance to nauth
nauth does not use client certificates or SPIFFE identities. The general lesson, that two parsers of the same identity data must agree, applies to its JWT and cookie parsing, but there is no direct analogue. Low relevance.

## References
- https://github.com/istio/istio/security/advisories/GHSA-232f-jhpg-rvj4
- https://istio.io/latest/news/security/istio-security-2026-011/
