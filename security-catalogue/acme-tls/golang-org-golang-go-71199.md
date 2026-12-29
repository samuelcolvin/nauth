---
id: "golang/go#71199"
project: golang.org/x/crypto/acme/autocert
category: acme-tls
published: 2025-01-09
severity: low
cvss: unknown
affected: unknown
fixed: unknown
class: cache probe before host policy check
relevance: medium
summary: "Manager.GetCertificate probed the cache for challenge requests before checking the host policy."
---

# golang/go#71199: Manager.GetCertificate probed the cache for challenge requests before checking the host policy.

## What happened
For a challenge handshake with no entry in the certTokens map, GetCertificate looked the name up in the Cache without first calling HostPolicy. An attacker could force repeated cache misses and use any latency of the cache backend against the server. The Go team handled it as a PUBLIC track security issue because of its minimal impact; the proposed fix moves the host policy check above the cache probe.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth orders for one name, the host of `site.url`, which `config::resolve_tls` takes from the configuration. No request, SNI value or `Host` header starts an order or chooses its name: orders begin only in `Acme::check`, on a timer. `acme::Resolver` serves the one certificate whatever SNI the client sends, and `server::route` then refuses a request whose host is not the site's.

## References
- https://github.com/golang/go/issues/71199
