---
id: letsencrypt-invalid-idn-2025
project: Let's Encrypt / Boulder
category: acme-tls
published: 2025-05-14
severity: unknown
cvss: unknown
affected: At least one certificate with the SAN xn--2ug.walesbonner.net
fixed: No code change; bug resolved as invalid
class: internationalised domain name handling
relevance: low
summary: "Let's Encrypt issued a certificate for a punycode label that encodes U+200E LEFT-TO-RIGHT MARK, a code point IDNA 2003 and IDNA 2008 both disallow."
---

# letsencrypt-invalid-idn-2025: Let's Encrypt issued a certificate for a punycode label that encodes U+200E LEFT-TO-RIGHT MARK, a code point IDNA 2003 and IDNA 2008 both disallow.

## What happened
A researcher filed a certificate problem report on 2025-05-14 for a certificate whose SAN contained the label xn--2ug, which encodes the character U+200E. The Baseline Requirements contain an exception for P-labels that need not conform to IDNA 2003, and Mozilla and Chrome found no violation, so the bug was closed as invalid. Let's Encrypt discussed voluntary restrictions without deciding on one. What a client can do: Accept hostnames in configuration only as lowercase ASCII A-labels, validate them before ordering, and compare the names in the issued certificate with the names requested.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. The name nauth orders is the host of `site.url` as the `url` crate parsed it, which is lower-case ASCII with an internationalised name in its punycode form. `config::resolve_tls` refuses an address, a single label and a trailing dot.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1966515
