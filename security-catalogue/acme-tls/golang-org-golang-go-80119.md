---
id: "golang/go#80119"
project: golang.org/x/crypto/acme/autocert
category: acme-tls
published: 2026-06-23
severity: low
cvss: unknown
affected: unknown
fixed: unknown
class: data race during concurrent issuance
relevance: medium
summary: "Concurrent GetCertificate calls for the same name raced on certState.locked in createCert."
---

# golang/go#80119: Concurrent GetCertificate calls for the same name raced on certState.locked in createCert.

## What happened
Eight goroutines calling GetCertificate for one server name produce a race detector report: a read of certState.locked at autocert.go:574 and a write at line 584. The issue says it was first reported privately and judged not to be a vulnerability.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. An instance orders only after `acme::claim_order` marks the record with a conditional write (`Store::update`), and the mark lasts 15 minutes; challenge answers, the certificate and failures are written the same way. A challenge answer is tied to the order by being written by the instance that holds the claim. On a `file://` store an update is last write wins, so two instances there could both order; the README says a directory store is for one instance.

## References
- https://github.com/golang/go/issues/80119
