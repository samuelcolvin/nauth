---
id: "caddyserver/caddy#5036"
project: Caddy
category: acme-tls
published: 2022-09-13
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: fail-open permission check for on-demand TLS
relevance: medium
summary: "An on_demand_tls 'ask' URL that expands to an empty string was treated as if no ask endpoint were configured, so every certificate was issued."
---

# caddyserver/caddy#5036: An on_demand_tls 'ask' URL that expands to an empty string was treated as if no ask endpoint were configured, so every certificate was issued.

## What happened
The reporter set 'ask {env.ON_DEMAND_TLS_ASK}' in the on_demand_tls global option. When the environment variable was missing, Caddy behaved as if the ask option did not exist and created a certificate for any requested name, instead of refusing every request. The issue reports the behaviour; the page read does not state the release that changed it.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth orders for one name, the host of `site.url`, which `config::resolve_tls` takes from the configuration. No request, SNI value or `Host` header starts an order or chooses its name: orders begin only in `Acme::check`, on a timer. `acme::Resolver` serves the one certificate whatever SNI the client sends, and `server::route` then refuses a request whose host is not the site's.

## References
- https://github.com/caddyserver/caddy/issues/5036
