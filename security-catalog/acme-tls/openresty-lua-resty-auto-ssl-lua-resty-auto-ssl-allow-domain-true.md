---
id: lua-resty-auto-ssl-allow-domain-true
project: OpenResty lua-resty-auto-ssl
category: acme-tls
published: unknown
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: arbitrary hostname issuance; registration flooding
relevance: medium
summary: "An allow_domain function that returns true for every name lets bogus SNI hostnames trigger an unlimited number of registration attempts."
---

# lua-resty-auto-ssl-allow-domain-true: An allow_domain function that returns true for every name lets bogus SNI hostnames trigger an unlimited number of registration attempts.

## What happened
lua-resty-auto-ssl registers a certificate for the domain of the incoming request. The README says the default allow_domain returns false, and warns that if it returns true for all domains, bogus SNI hostnames can be used to trigger an indefinite number of SSL registration attempts. It recommends an allowlist of domains. The research agent could not confirm every detail of this entry on a page it read.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth orders for one name, the host of `site.url`, which `config::resolve_tls` takes from the configuration. No request, SNI value or `Host` header starts an order or chooses its name: orders begin only in `Acme::check`, on a timer. `acme::Resolver` serves the one certificate whatever SNI the client sends, and `server::route` then refuses a request whose host is not the site's.

## References
- https://github.com/auto-ssl/lua-resty-auto-ssl/blob/master/README.md
