---
id: certbot-nginx-redirect-host-header-2018
project: certbot (nginx plugin)
category: acme-tls
published: 2018-01-26
severity: unknown
cvss: unknown
affected: before 0.21.1
fixed: 0.21.1 (2018-01-25)
class: redirect built from the Host header (cache poisoning)
relevance: high
summary: "The HTTP to HTTPS redirect that the nginx plugin wrote used $host, so a request with a forged Host header was redirected to an arbitrary domain."
---

# certbot-nginx-redirect-host-header-2018: The HTTP to HTTPS redirect that the nginx plugin wrote used $host, so a request with a forged Host header was redirected to an arbitrary domain.

## What happened
Certbot added 'return 301 https://$host$request_uri;' to nginx configurations. When that directive is in the default server block, the redirect target comes from the request's Host header. On its own only the requester sees the redirect, but a misconfigured or vulnerable cache between nginx and its users could store it and serve it to other users. From 0.21.1 the plugin checks that the Host header has an expected value before redirecting.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `server::https_location` builds the redirect of the plain HTTP listener from `site.url` in the configuration and the request's path and query; the `Host` header and `X-Forwarded-*` are not read. The property `plain_http_redirect_stays_on_the_site` in tests/properties.rs and the unit test `https_locations` check that no target leaves the site, and the redirect has `Cache-Control: no-store`. Still open, in known-security-issues.md: the request was already sent in the clear, and nauth sends no `Strict-Transport-Security` header.

## References
- https://community.letsencrypt.org/t/security-issue-with-redirects-added-by-certbots-nginx-plugin/51493
- https://github.com/certbot/certbot/blob/main/certbot/CHANGELOG.md
- https://github.com/certbot/certbot/pull/5479
