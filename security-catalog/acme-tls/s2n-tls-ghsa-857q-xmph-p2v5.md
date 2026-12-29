---
id: GHSA-857q-xmph-p2v5
project: s2n-tls
category: acme-tls
published: 2024-08-09
severity: medium
cvss: 4.8
affected: "< 1.5.0 (crate s2n-tls < 0.3.0)"
fixed: 1.5.0 (crate 0.3.0)
class: client authentication silently not enabled
relevance: low
summary: "Calling s2n_connection_set_config() before s2n_connection_set_client_auth_type() leaves client authentication disabled on the server."
---

# GHSA-857q-xmph-p2v5: Calling s2n_connection_set_config() before s2n_connection_set_client_auth_type() leaves client authentication disabled on the server.

## What happened
An API ordering issue means that a server which enables client authentication per connection after setting the config does not actually request or require a client certificate, although the code appears to enable it. Calling the two functions in the other order, or enabling client auth on the config with s2n_config_set_client_auth_type(), is not affected. The result is an mTLS server that accepts unauthenticated clients.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth serves one site with one certificate, asks for no client certificate and has no per-SNI TLS options, so SNI selects nothing. `acme::Resolver` returns the same certificate for any SNI, and `server::route` refuses a request whose `Host` or `:authority` is not the site's host. rustls keeps resumption state in the memory of one instance and nauth sets no ticket key, so a resumed session carries no authentication.

## References
- https://github.com/aws/s2n-tls/security/advisories/GHSA-857q-xmph-p2v5
- https://osv.dev/vulnerability/GHSA-857q-xmph-p2v5
