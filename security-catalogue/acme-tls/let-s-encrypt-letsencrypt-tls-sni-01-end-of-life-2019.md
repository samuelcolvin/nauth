---
id: letsencrypt-tls-sni-01-end-of-life-2019
project: Let's Encrypt / Boulder
category: acme-tls
published: 2018-10-08
severity: unknown
cvss: unknown
affected: Clients still using TLS-SNI-01 after January 2018
fixed: Disabled in staging 2019-01-23; production brownout from 2019-02-13; fully disabled in production 2019-03-13
class: challenge type removal, client breakage
relevance: low
summary: "Let's Encrypt removed TLS-SNI-01 for all accounts on 2019-03-13 after a staging shutdown and a one-week production brownout."
---

# letsencrypt-tls-sni-01-end-of-life-2019: Let's Encrypt removed TLS-SNI-01 for all accounts on 2019-03-13 after a staging shutdown and a one-week production brownout.

## What happened
After the January 2018 shared-hosting flaw, TLS-SNI-01 stayed available to accounts that had already used it. The end-of-life post of 2018-10-08 announced the removal, staging was disabled on 2019-01-23, a production brownout began on 2019-02-13 and the method was re-enabled on 2019-02-20, and it was fully disabled in production on 2019-03-13. Clients that had not moved to HTTP-01, DNS-01 or TLS-ALPN-01 stopped renewing. What a client can do: Choose the challenge from the list the server offers in each authorization rather than assuming one exists, and surface renewal failures early enough that a removed challenge type is noticed before the certificate expires.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth implements only `http-01`. It does not offer the `acme-tls/1` ALPN protocol and never asks for a TLS-based challenge, so it cannot be made to answer one.

## References
- https://community.letsencrypt.org/t/march-13-2019-end-of-life-for-all-tls-sni-01-validation-support/74209
- https://letsencrypt.org/docs/challenge-types/
