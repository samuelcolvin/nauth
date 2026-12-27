---
id: letsencrypt-key-compromise-revocation-gap-2020
project: Let's Encrypt / Boulder
category: acme-tls
published: 2020-03-26
severity: unknown
cvss: unknown
affected: Certificates sharing a key that had been revoked as keyCompromise through the ACME API before 2020-05-19
fixed: Automated key blocking for ACME keyCompromise revocations deployed 2020-05-19
class: compromised key not blocked
relevance: low
summary: "Revoking a certificate for keyCompromise through the ACME API did not block the key, so Let's Encrypt kept issuing certificates for keys reported as compromised."
---

# letsencrypt-key-compromise-revocation-gap-2020: Revoking a certificate for keyCompromise through the ACME API did not block the key, so Let's Encrypt kept issuing certificates for keys reported as compromised.

## What happened
Matt Palmer revoked certificates through the ACME API with reason keyCompromise in March 2020 and reported that the keys were not blocked. Only reports sent by email caused the key to be blocked and the other certificates using it to be revoked. Six certificates were affected and a later audit listed 22 more serial numbers. Let's Encrypt blocked the two keys on 2020-03-31 and deployed automatic blocking on 2020-05-19. What a client can do: After any suspected exposure of a certificate key, revoke with reason keyCompromise and generate a new key; never reuse a key that might have been disclosed.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth requests no Must-Staple extension, staples no OCSP response and never revokes a certificate. It relies on renewal: a new key for every order and the renewal window the authority gives.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1625322
