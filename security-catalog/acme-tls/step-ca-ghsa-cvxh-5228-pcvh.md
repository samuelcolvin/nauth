---
id: GHSA-cvxh-5228-pcvh
project: step-ca (smallstep/certificates)
category: acme-tls
published: 2026-12-23
severity: high
cvss: 7.1
affected: step-ca >= 0.23.0, <= 0.30.2
fixed: v0.31.0
class: challenge not bound to its authorization
relevance: low
summary: "step-ca checked that an account owned a device-attest-01 challenge but not that the challenge belonged to the authorization named in the URL, so a certificate could be issued for a key that was never attested."
---

# GHSA-cvxh-5228-pcvh: step-ca checked that an account owned a device-attest-01 challenge but not that the challenge belonged to the authorization named in the URL, so a certificate could be issued for a key that was never attested.

## What happened
step-ca verified that the account owned the challenge, but not that the challenge belonged to the authorization in the URL or that the account owned that authorization. An attacker could create two orders, submit a valid attestation for the first challenge to the second authorization's URL, and then finalize the first order with any CSR key, because no fingerprint was recorded and the key check was skipped. The Smallstep team found it; version 0.31.0 adds the checks. What a client can do: In the client, keep each challenge tied to the order, authorization and hostname it came from, and never answer a token for a hostname other than the one its authorization names.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth is an ACME client only: it validates nothing for anyone and issues nothing. The finding matters to nauth as a statement about how far to trust a certificate authority, and nauth checks the certificate it is sent (`acme::check_issued`).

## References
- https://github.com/smallstep/certificates/security/advisories/GHSA-cvxh-5228-pcvh
- https://github.com/smallstep/certificates/security/advisories
