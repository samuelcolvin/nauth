---
id: "caddyserver/caddy#6188"
project: Caddy
category: acme-tls
published: 2024-03-22
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: on-demand TLS issuance loop driven by certificate transparency scanners
relevance: medium
summary: "Scanners that read CT logs and probe subdomains of each new certificate cause on-demand TLS behind a wildcard DNS record to issue ever deeper names."
---

# caddyserver/caddy#6188: Scanners that read CT logs and probe subdomains of each new certificate cause on-demand TLS behind a wildcard DNS record to issue ever deeper names.

## What happened
A wildcard DNS record points many label depths at a Caddy server with on-demand TLS. Scanners load newly issued names from certificate transparency and try subdomains of them, such as www.www.www.example. Each probe makes Caddy issue another certificate, which the scanners then see, and the loop continues until the hostname length limit or a CA rate limit is reached.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth orders for one name, the host of `site.url`, which `config::resolve_tls` takes from the configuration. No request, SNI value or `Host` header starts an order or chooses its name: orders begin only in `Acme::check`, on a timer. `acme::Resolver` serves the one certificate whatever SNI the client sends, and `server::route` then refuses a request whose host is not the site's.

## References
- https://github.com/caddyserver/caddy/issues/6188
