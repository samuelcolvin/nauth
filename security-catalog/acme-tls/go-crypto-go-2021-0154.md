---
id: GO-2021-0154
project: Go crypto/tls
category: acme-tls
published: 2022-05-25
severity: unknown
cvss: unknown
affected: Go 1.1.0 to < 1.3.2
fixed: "1.3.2"
class: client certificate spoofing via session tickets
relevance: low
summary: "With SessionTicketsDisabled set and client certificate authentication on, a client can claim any client certificate (CVE-2014-7189)."
---

# GO-2021-0154: With SessionTicketsDisabled set and client certificate authentication on, a client can claim any client certificate (CVE-2014-7189).

## What happened
If a server enables TLS client authentication with certificates and explicitly sets SessionTicketsDisabled to true, a malicious client can falsely assert ownership of any client certificate it wishes. The Go database gives no more of the mechanism than that. The published date is that of the Go vulnerability database entry; the bug was fixed in Go 1.3.2.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth serves one site with one certificate, asks for no client certificate and has no per-SNI TLS options, so SNI selects nothing. `acme::Resolver` returns the same certificate for any SNI, and `server::route` refuses a request whose `Host` or `:authority` is not the site's host. rustls keeps resumption state in the memory of one instance and nauth sets no ticket key, so a resumed session carries no authentication.

## References
- https://osv.dev/vulnerability/GO-2021-0154
- https://pkg.go.dev/vuln/GO-2021-0154
