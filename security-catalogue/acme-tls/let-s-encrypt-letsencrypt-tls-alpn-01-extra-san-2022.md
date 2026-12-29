---
id: letsencrypt-tls-alpn-01-extra-san-2022
project: Let's Encrypt / Boulder
category: acme-tls
published: 2022-01-29
severity: unknown
cvss: unknown
affected: 3 authorizations and 3 certificates
fixed: Boulder PR 5916 deployed 2022-01-29
class: challenge certificate validation
relevance: low
summary: "Boulder accepted a TLS-ALPN-01 challenge certificate that carried an extra subjectAltName entry of another type beside the validated DNS name."
---

# letsencrypt-tls-alpn-01-extra-san-2022: Boulder accepted a TLS-ALPN-01 challenge certificate that carried an extra subjectAltName entry of another type beside the validated DNS name.

## What happened
Andrew Ayer reported on 2022-01-28 that Boulder checked the challenge certificate for exactly one dNSName but did not reject other SAN entry types, such as an IP address entry of 127.0.0.1, although RFC 8737 requires no other entries. Let's Encrypt reviewed 625,028 challenge certificates, found 812 with more than one SAN entry, and determined that 3 authorizations and 3 certificates were affected. The fix was deployed within hours and the affected items were revoked. What a client can do: If TLS-ALPN-01 is ever implemented, build the challenge certificate with exactly one SAN entry, since the CA now rejects anything looser.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth implements only `http-01`. It does not offer the `acme-tls/1` ALPN protocol and never asks for a TLS-based challenge, so it cannot be made to answer one.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1752670
