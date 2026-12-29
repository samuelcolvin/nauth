---
id: GHSA-p7fh-jw2q-8j43
project: s2n-tls
category: acme-tls
published: 2024-07-19
severity: high
cvss: unknown
affected: "< 1.4.18"
fixed: "1.4.18"
class: session ticket encryption race
relevance: low
summary: "Under multi-threaded use of one s2n_config, a session ticket may be encrypted so that someone other than the server can decrypt it."
---

# GHSA-p7fh-jw2q-8j43: Under multi-threaded use of one s2n_config, a session ticket may be encrypted so that someone other than the server can decrypt it.

## What happened
When an s2n_config struct is shared by threads that perform TLS handshakes concurrently, an individual stateless session ticket can be encrypted in a way that an entity other than the original server can decrypt. For TLS 1.2 an observer of the traffic could use the faulty ticket to decrypt the session offline; the advisory describes a different, impersonation-based impact for TLS 1.3. No AWS service was affected.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth serves one site with one certificate, asks for no client certificate and has no per-SNI TLS options, so SNI selects nothing. `acme::Resolver` returns the same certificate for any SNI, and `server::route` refuses a request whose `Host` or `:authority` is not the site's host. rustls keeps resumption state in the memory of one instance and nauth sets no ticket key, so a resumed session carries no authentication.

## References
- https://github.com/aws/s2n-tls/security/advisories/GHSA-p7fh-jw2q-8j43
