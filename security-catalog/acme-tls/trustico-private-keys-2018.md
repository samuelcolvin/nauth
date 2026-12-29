---
id: trustico-private-keys-2018
project: Trustico / DigiCert (reseller key custody)
category: acme-tls
published: 2018-03-02
severity: unknown
cvss: unknown
affected: About 23,000 certificates sold by Trustico (GeoTrust, Thawte, RapidSSL brands)
fixed: DigiCert revoked the certificates after receiving the private keys
class: private key custody, keys held by a third party
relevance: medium
summary: "A reseller that had kept customers' private keys emailed about 23,000 of them to the CA, which then revoked every matching certificate."
---

# trustico-private-keys-2018: A reseller that had kept customers' private keys emailed about 23,000 of them to the CA, which then revoked every matching certificate.

## What happened
Trustico let customers generate private keys during ordering and kept them, in what it described as cold storage. During a dispute it asked DigiCert to revoke its customers' certificates as compromised, and the private keys were emailed to DigiCert, first reported as about 20,000 and revised to about 23,000; the two companies disputed who asked for the email. Once the CA had the keys it treated them as compromised, and DigiCert announced the revocations on 2018-02-28. Customers lost working certificates at short notice. What a client can do: Generate the certificate key on the server that uses it, never send it to the CA or another service, and treat every copy in shared storage or a backup as a place where disclosure forces revocation.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `Order::finalize` of `instant-acme` makes a new key pair for every order with rcgen on aws-lc-rs, inside nauth, and only the CSR leaves the process. The key is never reused for a renewal, and no third party holds it. `acme::check_issued` checks that the certificate returned is for that key.

## References
- https://www.techtarget.com/cybersecurity/news/252436120/23000-Symantec-certificates-revoked-following-leak-of-private-keys
- https://www.incibe.es/en/incibe-cert/publications/cybersecurity-highlights/23000-revoked-certificates-trustico-digicert
