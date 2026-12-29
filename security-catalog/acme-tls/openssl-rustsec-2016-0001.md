---
id: RUSTSEC-2016-0001
project: openssl (rust-openssl)
category: acme-tls
published: 2016-11-05
severity: high
cvss: 8.1
affected: "< 0.9.0"
fixed: "0.9.0"
class: insecure TLS defaults
relevance: medium
summary: "rust-openssl before 0.9.0 had certificate verification off by default and no hostname verification API (CVE-2016-10931)."
---

# RUSTSEC-2016-0001: rust-openssl before 0.9.0 had certificate verification off by default and no hostname verification API (CVE-2016-10931).

## What happened
The crate shipped insecure defaults: certificate verification was disabled unless the developer turned it on, and there was no API to check the hostname. Applications that did not configure this themselves were open to man-in-the-middle attacks. Version 0.9.0 enabled verification by default and added SslConnector and SslAcceptor with hostname verification.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `config::resolve_tls` refuses a `tls.directory` that is not `https`, except `http` on loopback for a test authority (unit test `tls_settings`). Every request to the authority goes through `tls::http_client`: the operating system's certificate verifier, no redirects followed, a 15 second timeout. nauth has no option that turns verification off.

## References
- https://osv.dev/vulnerability/RUSTSEC-2016-0001
- https://rustsec.org/advisories/RUSTSEC-2016-0001.html
- https://github.com/advisories/GHSA-34p9-f4q3-c4r7
