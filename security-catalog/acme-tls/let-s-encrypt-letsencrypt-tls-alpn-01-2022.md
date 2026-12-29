---
id: letsencrypt-tls-alpn-01-2022
project: Let's Encrypt / Boulder
category: acme-tls
published: 2022-01-25
severity: unknown
cvss: unknown
affected: 2,710,533 unexpired certificates validated with TLS-ALPN-01 before 2022-01-26 00:48 UTC
fixed: Boulder PRs 5905 and 5906 deployed 2022-01-26; revocation began 2022-01-28
class: challenge validation non-compliance, mass revocation
relevance: low
summary: "Boulder's TLS-ALPN-01 validation did not enforce TLS 1.2 and accepted an obsolete OID for the acmeIdentifier extension, and every certificate validated that way was revoked within five days."
---

# letsencrypt-tls-alpn-01-2022: Boulder's TLS-ALPN-01 validation did not enforce TLS 1.2 and accepted an obsolete OID for the acmeIdentifier extension, and every certificate validated that way was revoked within five days.

## What happened
A third party reading the Boulder source reported on 2022-01-25 that the validation client did not enforce a TLS 1.2 minimum, inheriting Go's TLS 1.0 default, and that it accepted the obsolete OID 1.3.6.1.5.5.7.1.30.1 alongside 1.3.6.1.5.5.7.1.31. Let's Encrypt disabled the method, revoked unexpired TLS-ALPN-01 authorizations, deployed fixes and re-enabled it within eight hours. The 2,710,533 affected certificates, under 1 percent of active ones, were considered misissued and revoked from 2022-01-28, with email notice only to accounts that had a valid address. What a client can do: A correct client still had its certificates revoked with about three days of notice, so check ARI often and renew automatically when the CA asks.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth implements only `http-01`. It does not offer the `acme-tls/1` ALPN protocol and never asks for a TLS-based challenge, so it cannot be made to answer one.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1751984
- https://community.letsencrypt.org/t/2022-01-25-issue-with-tls-alpn-01-validation-method/170450
