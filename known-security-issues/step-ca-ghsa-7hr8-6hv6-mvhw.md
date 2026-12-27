---
id: GHSA-7hr8-6hv6-mvhw
project: step-ca (smallstep certificates)
category: acme-tls
published: 2026-12-22
severity: critical
cvss: 9.6
affected: github.com/smallstep/certificates >= 0.24.0, <= 0.30.2
fixed: v0.31.0
class: identifier not bound to the attested device
relevance: low
summary: "With TPM attestation, step-ca accepted any requested permanent identifier when the AK certificate had no PermanentIdentifier SAN."
---

# GHSA-7hr8-6hv6-mvhw: With TPM attestation, step-ca accepted any requested permanent identifier when the AK certificate had no PermanentIdentifier SAN.

## What happened
In device-attest-01 with the tpm format the client presents an Attestation Key certificate chaining to a configured root. step-ca compared the identifier in the ACME order with the AK certificate only if that certificate had a PermanentIdentifier SAN. AK certificates often lack one, and then no comparison was made. A client with any accepted TPM could obtain a certificate carrying another device's identifier, bound to its own attested key.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth is an ACME client only: it validates nothing for anyone and issues nothing. The finding matters to nauth as a statement about how far to trust a certificate authority, and nauth checks the certificate it is sent (`acme::check_issued`).

## References
- https://github.com/smallstep/certificates/security/advisories/GHSA-7hr8-6hv6-mvhw
