---
id: GHSA-jp6w-hg94-2qv9
project: step-ca (smallstep/certificates)
category: acme-tls
published: 2026-12-22
severity: medium
cvss: 5.3
affected: step-ca >= v0.13.0, <= v0.30.2
fixed: v0.31.0
class: unauthenticated memory exhaustion
relevance: low
summary: "step-ca buffered the whole body of any ACME POST before checking the signature, the account or the provisioner, with no size limit."
---

# GHSA-jp6w-hg94-2qv9: step-ca buffered the whole body of any ACME POST before checking the signature, the account or the provisioner, with no size limit.

## What happened
step-ca read the entire ACME request body into memory before parsing the JWS, with no size limit, and before signature, account or provisioner checks. No credentials were needed and the body did not need to be valid JWS; all ACME POST endpoints were affected. The built-in server's 15-second client send timeout did not cap the volume of data received. GitHub rates it Moderate with CVSS 5.3, and the advisory lists no CVE. What a client can do: On any listener exposed to the Internet, including the port 80 challenge responder, limit header and body sizes and read times before doing any other work.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth is an ACME client only: it validates nothing for anyone and issues nothing. The finding matters to nauth as a statement about how far to trust a certificate authority, and nauth checks the certificate it is sent (`acme::check_issued`).

## References
- https://github.com/smallstep/certificates/security/advisories/GHSA-jp6w-hg94-2qv9
