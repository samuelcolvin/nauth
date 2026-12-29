---
id: letsencrypt-caa-case-sensitive-tag-2018
project: Let's Encrypt / Boulder
category: acme-tls
published: 2018-05-18
severity: unknown
cvss: unknown
affected: Boulder CAA processing before the fix
fixed: Fixed and deployed to production within about three hours of the report
class: CAA processing, case handling
relevance: low
summary: "Boulder matched CAA property tags case-sensitively, so a record whose tag was not lowercase was ignored."
---

# letsencrypt-caa-case-sensitive-tag-2018: Boulder matched CAA property tags case-sensitively, so a record whose tag was not lowercase was ignored.

## What happened
Corey Bonnell of Trustwave reported that Let's Encrypt ignored CAA records whose tags were not written in lowercase, although RFC 6844 section 5.1 says tag matching is case insensitive. One certificate was issued in violation and revoked. A scan of names issued in the previous 90 days found 11 certificates that current CAA records would not have allowed. Let's Encrypt disabled production issuance while the fix was deployed. What a client can do: Publish CAA records in the canonical lowercase form and test them against the CA's staging environment, since a parser difference at the CA silently turns a restriction into no restriction.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This is an error inside a certificate authority, which no client can prevent. What nauth does about the class: it asks the authority for the renewal window every `tls.check` and renews at once when told to, makes a new key for every order, and checks the certificate it is sent with `acme::check_issued`.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1462735
