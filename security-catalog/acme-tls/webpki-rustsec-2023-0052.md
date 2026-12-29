---
id: RUSTSEC-2023-0052
project: webpki
category: acme-tls
published: 2023-08-22
severity: high
cvss: 7.5
affected: "< 0.22.2"
fixed: "0.22.2"
class: path building CPU exhaustion
relevance: low
summary: "webpki spends CPU time exponential in the number of candidate certificates when given a pathological chain."
---

# RUSTSEC-2023-0052: webpki spends CPU time exponential in the number of candidate certificates when given a pathological chain.

## What happened
Given a pathological certificate chain, path building tries candidates at each step with exponential total work. TLS clients and TLS servers that accept client certificates are affected, before any certificate is trusted. webpki 0.22.1 held a partial fix and 0.22.2 further fixes; the issue was first reported as briansmith/webpki issue 69.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. As a server nauth verifies no client certificate. As a client, for the authority, Google and GitHub, it verifies through `rustls-platform-verifier`, which is the operating system's verifier, and `deny.toml` bans `webpki-roots`. The finding is a reason to keep `cargo deny check advisories` in `make lint`.

## References
- https://osv.dev/vulnerability/RUSTSEC-2023-0052
- https://rustsec.org/advisories/RUSTSEC-2023-0052.html
- https://github.com/advisories/GHSA-8qv2-5vq6-g2g7
