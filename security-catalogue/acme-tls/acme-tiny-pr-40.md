---
id: acme-tiny-pr-40
project: acme-tiny
category: acme-tls
published: 2015-12-11
severity: unknown
cvss: unknown
affected: when run on Python before 2.7.9 or 3.4.3
fixed: unknown (pull request closed 2015-12-15)
class: TLS certificate verification missing
relevance: medium
summary: "acme-tiny called urlopen without a verifying SSL context, and older Python versions do not verify certificates by default."
---

# acme-tiny-pr-40: acme-tiny called urlopen without a verifying SSL context, and older Python versions do not verify certificates by default.

## What happened
The pull request states that without verification a man-in-the-middle could have their own key certified for the victim's domain. A commenter demonstrated that urlopen on older Python accepts a certificate that does not match the host. The proposed change used ssl.create_default_context, which fails on Python older than 2.7.9 or 3.4.3; the discussion weighed that against the project's rule of having no dependencies.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `config::resolve_tls` refuses a `tls.directory` that is not `https`, except `http` on loopback for a test authority (unit test `tls_settings`). Every request to the authority goes through `tls::http_client`: the operating system's certificate verifier, no redirects followed, a 15 second timeout. nauth has no option that turns verification off.

## References
- https://github.com/diafygi/acme-tiny/pull/40
