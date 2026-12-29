---
id: hsts-absent-first-request-interception
project: HTTP Strict Transport Security
category: acme-tls
published: unknown
severity: unknown
cvss: unknown
affected: Any site that redirects plain HTTP to HTTPS without HSTS, or on a first visit without preload
fixed: Send Strict-Transport-Security on HTTPS responses; preload mitigates the first-visit gap
class: plain-HTTP downgrade (SSL stripping)
relevance: high
summary: "A valid certificate does not protect a visitor whose first request goes over plain HTTP: a network attacker can act on that request before the redirect to HTTPS happens."
---

# hsts-absent-first-request-interception: A valid certificate does not protect a visitor whose first request goes over plain HTTP: a network attacker can act on that request before the redirect to HTTPS happens.

## What happened
MDN states that a browser enforces HSTS only after it has received the header over a secure connection, and that if it loads an insecure http URL before knowing the host is an HSTS host, the initial request is vulnerable to network attacks. The usual flow of an HTTP request followed by a 301 to HTTPS therefore leaves the first request exposed. For a known HSTS host the browser upgrades http to https itself and does not allow users to click through certificate errors. The sslstrip tool by Moxie Marlinspike is a man-in-the-middle tool that implements SSL stripping. What a client can do: Once a certificate is in place, send Strict-Transport-Security on every HTTPS response, keep port 80 limited to the ACME challenge and a redirect, and never serve application content or accept credentials over plain HTTP.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `server::https_location` builds the redirect of the plain HTTP listener from `site.url` in the configuration and the request's path and query; the `Host` header and `X-Forwarded-*` are not read. The property `plain_http_redirect_stays_on_the_site` in tests/properties.rs and the unit test `https_locations` check that no target leaves the site, and the redirect has `Cache-Control: no-store`. Still open, in known-security-issues.md: the request was already sent in the clear, and nauth sends no `Strict-Transport-Security` header.

## References
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security
- https://github.com/moxie0/sslstrip
