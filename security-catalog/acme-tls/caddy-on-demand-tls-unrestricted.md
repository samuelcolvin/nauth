---
id: caddy-on-demand-tls-unrestricted
project: Caddy / certmagic
category: acme-tls
published: unknown
severity: unknown
cvss: unknown
affected: unknown
fixed: unknown
class: on-demand TLS abuse; arbitrary hostname issuance
relevance: medium
summary: "On-demand TLS without an 'ask' endpoint or permission module obtains a certificate for any SNI name a client sends, so anyone can exhaust the CA rate limits."
---

# caddy-on-demand-tls-unrestricted: On-demand TLS without an 'ask' endpoint or permission module obtains a certificate for any SNI name a client sends, so anyone can exhaust the CA rate limits.

## What happened
With on-demand TLS, a handshake for a server name Caddy has no certificate for is held while Caddy obtains one. The Caddy documentation states that the feature must be both enabled and restricted to prevent abuse, and that the primary restriction is an 'ask' endpoint that Caddy queries for permission before issuing. Caddy logs 'YOUR SERVER MAY BE VULNERABLE TO ABUSE: on-demand TLS is enabled, but no protections are in place' when no restriction is configured (quoted in issue 5368). The research agent could not confirm every detail of this entry on a page it read.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth orders for one name, the host of `site.url`, which `config::resolve_tls` takes from the configuration. No request, SNI value or `Host` header starts an order or chooses its name: orders begin only in `Acme::check`, on a timer. `acme::Resolver` serves the one certificate whatever SNI the client sends, and `server::route` then refuses a request whose host is not the site's.

## References
- https://caddyserver.com/docs/automatic-https#on-demand-tls
- https://github.com/caddyserver/caddy/issues/5368
