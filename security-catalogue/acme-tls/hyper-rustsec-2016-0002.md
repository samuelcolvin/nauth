---
id: RUSTSEC-2016-0002
project: hyper
category: acme-tls
published: 2016-05-09
severity: medium
cvss: 4.8
affected: "< 0.9.4"
fixed: "0.9.4"
class: missing hostname verification
relevance: medium
summary: "hyper on Windows did not verify the hostname when making HTTPS requests (CVE-2016-10932)."
---

# RUSTSEC-2016-0002: hyper on Windows did not verify the hostname when making HTTPS requests (CVE-2016-10932).

## What happened
On Windows, every hyper version before 0.9.4 skipped hostname verification for HTTPS requests, so any valid CA-issued certificate was accepted regardless of the name in it. An on-path attacker with any valid certificate could intercept the connection. The fix uses the hostname verification built into rust-openssl.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `config::resolve_tls` refuses a `tls.directory` that is not `https`, except `http` on loopback for a test authority (unit test `tls_settings`). Every request to the authority goes through `tls::http_client`: the operating system's certificate verifier, no redirects followed, a 15 second timeout. nauth has no option that turns verification off.

## References
- https://osv.dev/vulnerability/RUSTSEC-2016-0002
- https://rustsec.org/advisories/RUSTSEC-2016-0002.html
- https://github.com/advisories/GHSA-9xjr-m6f3-v5wm
