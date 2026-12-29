---
id: axum-server-first-read-no-timeout
project: axum-server (hyper-util auto connection)
category: acme-tls
published: 2026-02-23
severity: unknown
cvss: unknown
affected: "axum-server releases before the change referenced as #195 (version not stated in the issue)"
fixed: unknown (Server::first_request_timeout on master, per the issue)
class: no timeout before first request (slow loris)
relevance: medium
summary: "axum-server issue 183: the read that detects the HTTP version has no timeout, so idle connections are held for ever."
---

# axum-server-first-read-no-timeout: axum-server issue 183: the read that detects the HTTP version has no timeout, so idle connections are held for ever.

## What happened
axum-server serves connections with serve_connection_with_upgrades(), which reads the first header line to decide between HTTP/1 and HTTP/2. hyper header_read_timeout and keep_alive_timeout apply only once one of those state machines is entered, and the first read has no timeout (hyper issue 3756). The reporter states the server can be denied service by opening 1024 TCP connections and never closing them. A maintainer comment says Server::first_request_timeout on master now bounds the time until the first request reaches the service. A related issue (116) records that the TLS handshake timeout setting was removed in the migration to hyper 1.0. This id is a slug, not a published identifier.

## Relevance to nauth
As of the `tls-acme` branch (pull request 24), where `tls.acme` makes nauth an ACME client and a TLS server. `server::serve` accepts a connection and spawns a task before the TLS handshake, so a slow handshake does not hold the accept loop, and the handshake must finish within `limits.header_timeout`. `silent_connections_are_closed` checks a connection with no handshake and one that is silent after it. The locked rustls is 0.23.49 with aws-lc-rs 1.20.0, and `make lint` runs `cargo deny check advisories`, which fails on a locked crate with an advisory. Still open: no limit on the number of connections or handshakes in progress.

## References
- https://github.com/programatik29/axum-server/issues/183
- https://github.com/hyperium/hyper/issues/3756
- https://github.com/programatik29/axum-server/issues/116
