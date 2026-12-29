---
id: acme-rfc8555-ssrf-validation
project: ACME protocol (RFC 8555)
category: acme-tls
published: 2019-03
severity: unknown
cvss: unknown
affected: ACME servers performing HTTP-01 validation
fixed: "CA-side: send validation queries only to servers on the public Internet"
class: server-side request forgery through validation
relevance: low
summary: "RFC 8555 section 10.4 describes how HTTP-01 validation lets any client make the ACME server send a GET to a host it names, and through a redirect to an arbitrary URL."
---

# acme-rfc8555-ssrf-validation: RFC 8555 section 10.4 describes how HTTP-01 validation lets any client make the ACME server send a GET to a host it names, and through a redirect to an arbitrary URL.

## What happened
The validation request is sent before the client has proved control of the domain, so any client can direct it at any domain. A redirect from an attacker-controlled domain turns that into a request for an arbitrary URL, and servers that include part of the validation response in errors for debugging leak content from hosts only the ACME server can reach. The RFC says operators should ensure validation queries go only to servers on the public Internet. What a client can do: A request to the challenge path is unauthenticated traffic from an unknown source: answer it from a fixed table, do no work proportional to the request, and never treat it as coming from the CA.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth is an ACME client only: it validates nothing for anyone and issues nothing. The finding matters to nauth as a statement about how far to trust a certificate authority, and nauth checks the certificate it is sent (`acme::check_issued`).

## References
- https://www.rfc-editor.org/rfc/rfc8555.txt
