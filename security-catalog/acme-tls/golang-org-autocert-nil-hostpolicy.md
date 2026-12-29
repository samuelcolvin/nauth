---
id: autocert-nil-hostpolicy
project: golang.org/x/crypto/acme/autocert
category: acme-tls
published: unknown
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: arbitrary hostname issuance; CA rate-limit exhaustion
relevance: medium
summary: "A Manager with a nil HostPolicy requests a certificate for any SNI name a client sends."
---

# autocert-nil-hostpolicy: A Manager with a nil HostPolicy requests a certificate for any SNI name a client sends.

## What happened
The doc comment of Manager.HostPolicy says that if it is nil all hosts are allowed, and that this opens an attack where clients connect to a server by IP address and pretend to be asking for an incorrect host name. The Manager then tries to obtain a certificate for that name, eventually reaches the CA's rate limit for certificate requests, and can no longer obtain the certificates it needs. Go issue 46439 proposes making nil mean 'reject all hosts' and is still open. The research agent could not confirm every detail of this entry on a page it read.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth orders for one name, the host of `site.url`, which `config::resolve_tls` takes from the configuration. No request, SNI value or `Host` header starts an order or chooses its name: orders begin only in `Acme::check`, on a timer. `acme::Resolver` serves the one certificate whatever SNI the client sends, and `server::route` then refuses a request whose host is not the site's.

## References
- https://github.com/golang/crypto/blob/master/acme/autocert/autocert.go
- https://github.com/golang/go/issues/46439
