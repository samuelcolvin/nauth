---
id: RUSTSEC-2023-0053
project: rustls-webpki
category: acme-tls
published: 2023-08-22
severity: high
cvss: 7.5
affected: "< 0.100.2; 0.101.0 to < 0.101.4"
fixed: 0.100.2, 0.101.4
class: path building CPU exhaustion
relevance: low
summary: "rustls-webpki spends CPU time exponential in the number of candidate certificates when given a pathological chain."
---

# RUSTSEC-2023-0053: rustls-webpki spends CPU time exponential in the number of candidate certificates when given a pathological chain.

## What happened
The same path-building flaw as in the original webpki crate: a crafted chain makes verification cost exponential in the number of candidates per step. Clients, and servers that accept client certificates, are affected. The fix gives each path building operation a budget of 100 signature verifications.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. As a server nauth verifies no client certificate. As a client, for the authority, Google and GitHub, it verifies through `rustls-platform-verifier`, which is the operating system's verifier, and `deny.toml` bans `webpki-roots`. The finding is a reason to keep `cargo deny check advisories` in `make lint`.

## References
- https://osv.dev/vulnerability/RUSTSEC-2023-0053
- https://rustsec.org/advisories/RUSTSEC-2023-0053.html
- https://github.com/advisories/GHSA-fh2r-99q2-6mmg
