---
id: acmetool-issue-157
project: acmetool (hlandau/acme)
category: acme-tls
published: 2016-04-12
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown (issue closed 2016-04-13)
class: unbounded response body read (memory exhaustion)
relevance: high
summary: "acmetool's OCSP checking had the same unbounded ioutil.ReadAll on an HTTP response body as lego issue 56."
---

# acmetool-issue-157: acmetool's OCSP checking had the same unbounded ioutil.ReadAll on an HTTP response body as lego issue 56.

## What happened
The report points at acmeapi/ocsp.go and at the lego issue that describes the attack: a party controlling the response can send data without end until the process runs out of memory. Follow-up comments note that other ioutil.ReadAll(res.Body) calls in acmeapi/api.go have the same problem.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This was open until this review: `instant-acme` collects a response body whole. nauth's `AcmeHttp` now wraps each body in `http_body_util::Limited` with a limit of 1 MiB, and `acme::error_text` keeps at most 500 characters of an error in the record. The test `oversized_answer_from_the_authority_is_refused` pads a valid directory past the limit. Requests also have the 15 second timeout of `tls::http_client`, and an order as a whole 5 minutes.

## References
- https://github.com/hlandau/acmetool/issues/157
- https://github.com/xenolf/lego/issues/56
