---
id: letsencrypt-ocsp-cdn-wrong-response-2019
project: Let's Encrypt / Boulder
category: acme-tls
published: 2019-08-27
severity: unknown
cvss: unknown
affected: "Let's Encrypt OCSP responses served through the CDN for POST requests with an Expect: 100-continue header"
fixed: Workaround 2019-08-21; CDN vendor confirmed a permanent fix 2019-08-26
class: OCSP, CDN caching
relevance: low
summary: "The CDN in front of Let's Encrypt's OCSP responders returned a valid OCSP response that was not the one requested."
---

# letsencrypt-ocsp-cdn-wrong-response-2019: The CDN in front of Let's Encrypt's OCSP responders returned a valid OCSP response that was not the one requested.

## What happened
Stefan Eissing, an Apache httpd developer, reported on 2019-08-20 that OCSP requests sometimes received a valid response that was not the one requested, violating RFC 6960. The only identified trigger was a POST request carrying the Expect: 100-continue header; the origin responders never saw the affected requests, so the fault was in the CDN layer. No certificates were affected and the number of wrong responses was described as very small. What a client can do: A server that staples revocation data must verify that the response is for its own certificate before using it; with OCSP now ended at Let's Encrypt, do not depend on it at all.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth requests no Must-Staple extension, staples no OCSP response and never revokes a certificate. It relies on renewal: a new key for every order and the renewal window the authority gives.

## References
- https://bugzilla.mozilla.org/show_bug.cgi?id=1576789
