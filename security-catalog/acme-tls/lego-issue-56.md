---
id: lego-issue-56
project: lego (xenolf/lego)
category: acme-tls
published: 2015-12-18
severity: unknown
cvss: unknown
affected: "0.1.0"
fixed: 0.1.1 (2015-12-18)
class: unbounded response body read (memory exhaustion)
relevance: high
summary: "GetOCSPForCert read the issuer certificate response with ioutil.ReadAll, so a network attacker could exhaust the process's memory."
---

# lego-issue-56: GetOCSPForCert read the issuer certificate response with ioutil.ReadAll, so a network attacker could exhaust the process's memory.

## What happened
The function fetched the issuer certificate and called ioutil.ReadAll(resp.Body) with no size limit. An attacker in a man-in-the-middle position could keep the connection open and send data until the application ran out of memory and panicked. Commenters noted the same pattern elsewhere in the code, and the author planned to replace every such read with a reader limited to 1 MB. The changelog lists 'Fix possible DOS on GetOCSPForCert' under Security.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. This was open until this review: `instant-acme` collects a response body whole. nauth's `AcmeHttp` now wraps each body in `http_body_util::Limited` with a limit of 1 MiB, and `acme::error_text` keeps at most 500 characters of an error in the record. The test `oversized_answer_from_the_authority_is_refused` pads a valid directory past the limit. Requests also have the 15 second timeout of `tls::http_client`, and an order as a whole 5 minutes.

## References
- https://github.com/xenolf/lego/issues/56
- https://github.com/go-acme/lego/blob/master/CHANGELOG.md
