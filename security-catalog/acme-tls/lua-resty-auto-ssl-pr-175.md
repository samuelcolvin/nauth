---
id: lua-resty-auto-ssl-pr-175
project: lua-resty-auto-ssl
category: acme-tls
published: 2019-05-01
severity: unknown
cvss: unknown
affected: before 0.13.0
fixed: 0.13.0 (2019-09-30)
class: shell argument escaping
relevance: low
summary: "Several shell commands were called with arguments that were not properly escaped."
---

# lua-resty-auto-ssl-pr-175: Several shell commands were called with arguments that were not properly escaped.

## What happened
The pull request says there were several places where shell scripts were called with arguments that might not be escaped if they contained spaces or other special characters. It moved blocking calls to the lua-shell-games library and applied the same quoting functions to the non-blocking calls made through lua-resty-shell. The author presents it as a correctness fix (for example a data directory with spaces). No advisory or CVE for command injection in this project was found in this search.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth does not run certbot, acme.sh or any shell for certificates: `instant-acme` is linked in. The only name ordered is the host of `site.url`, which `config::resolve_tls` requires to be a DNS name as the `url` crate parsed it, and `tls.contact` goes through `manage::normalize_email`. Neither comes from a request or from the admin API.

## References
- https://github.com/auto-ssl/lua-resty-auto-ssl/pull/175
- https://github.com/auto-ssl/lua-resty-auto-ssl/blob/master/CHANGELOG.md
