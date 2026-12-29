---
id: letsencrypt-key-reuse-revocation-dos-2021
project: Let's Encrypt / Boulder
category: acme-tls
published: 2021-11-23
severity: unknown
cvss: unknown
affected: Subscribers who shared one private key across many certificates; one key hash matched about 130,000 certificates
fixed: Hotfix (Boulder PR 5713) deployed 2021-10-14
class: revocation abuse, key reuse
relevance: medium
summary: "An account that proved control only of a certificate's hostnames could revoke it as keyCompromise, and Boulder then revoked every certificate using the same key."
---

# letsencrypt-key-reuse-revocation-dos-2021: An account that proved control only of a certificate's hostnames could revoke it as keyCompromise, and Boulder then revoked every certificate using the same key.

## What happened
On 2021-10-13 an account obtained a certificate for a hostname and about a minute later revoked an older certificate for that name with reason keyCompromise. Revocation for that reason should require proof of control of the private key, but the revoker had only proved control of the certificate's names. The bad-key-revoker daemon, running since 2020-05-19, then began revoking certificates sharing the key hash, which matched about 130,000 certificates. Let's Encrypt identified the cause on 2021-10-14 and the report was embargoed until December 2021. What a client can do: Generate a new certificate key for every issuance and never share one key across hostnames or tenants, so the compromise or revocation of one certificate cannot take down the others.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `Order::finalize` of `instant-acme` makes a new key pair for every order with rcgen on aws-lc-rs, inside nauth, and only the CSR leaves the process. The key is never reused for a renewal, and no third party holds it. `acme::check_issued` checks that the certificate returned is for that key.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1742704
