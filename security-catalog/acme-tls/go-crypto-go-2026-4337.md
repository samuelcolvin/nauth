---
id: GO-2026-4337
project: Go crypto/tls
category: acme-tls
published: 2026-02-05
severity: critical
cvss: 9.1
affected: Go < 1.24.13; 1.25.0 to < 1.25.7; 1.26.0-rc.1 to < 1.26.0-rc.3
fixed: 1.24.13, 1.25.7, 1.26.0-rc.3
class: session resumption ignores changed CA configuration
relevance: low
summary: "A resumed handshake can succeed although ClientCAs or RootCAs changed between the initial and the resumed handshake (CVE-2025-68121)."
---

# GO-2026-4337: A resumed handshake can succeed although ClientCAs or RootCAs changed between the initial and the resumed handshake (CVE-2025-68121).

## What happened
If the Config has its ClientCAs or RootCAs mutated between the first handshake and the resumption, which happens when a program calls Config.Clone and changes the copy or uses Config.GetConfigForClient, the resumed handshake may succeed when a full handshake would fail. A server can therefore resume a session with a client it would not have accepted under the configuration now in force, for example one selected per SNI. Traefik published GHSA-gv8r-9rw9-9697 for the effect on its HTTP/3 client authentication. The severity and 9.1 score are the CISA-ADP values in the CVE record; the Go database gives none.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. nauth serves one site with one certificate, asks for no client certificate and has no per-SNI TLS options, so SNI selects nothing. `acme::Resolver` returns the same certificate for any SNI, and `server::route` refuses a request whose `Host` or `:authority` is not the site's host. rustls keeps resumption state in the memory of one instance and nauth sets no ticket key, so a resumed session carries no authentication.

## References
- https://osv.dev/vulnerability/GO-2026-4337
- https://cveawg.mitre.org/api/cve/CVE-2025-68121
- https://pkg.go.dev/vuln/GO-2026-4337
- https://go.dev/issue/77217
