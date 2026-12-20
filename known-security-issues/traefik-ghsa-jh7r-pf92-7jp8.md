---
id: GHSA-jh7r-pf92-7jp8
project: traefik
category: proxy-webserver
published: 2026-12-18
severity: high
cvss: 8.7
affected: v3 >= v3.0.2, <= v3.7.22; v3 >= v3.8.0-rc.1, <= v3.8.2
fixed: v3.7.23, v3.8.3
class: DoS (memory exhaustion via HPACK amplification)
relevance: medium
summary: "Compress middleware allocates and sorts one entry per Accept-Encoding token, letting HPACK-indexed HTTP/2 headers exhaust memory"
---

# GHSA-jh7r-pf92-7jp8: Compress middleware: unbounded Accept-Encoding parsing allows unauthenticated memory exhaustion

## What happened
For each request the Compress middleware allocated an entry for every comma-separated token across all Accept-Encoding headers and sorted them, with no cap. Over HTTP/2 a client can use HPACK indexing to send headers that decode to around 1 MiB per stream while costing little on the wire, and the middleware then allocated roughly twenty times that. A few megabytes of upload could crash Traefik. Patched versions keep at most one entry per supported encoding.

## Relevance to nauth
nauth has no compression, but it splits comma-separated header lists itself: remove_hop_by_hop and upgrade_protocol in src/headers.rs collect a Vec from every Connection token. Decoded header size is bounded by max_header_list_size in src/server.rs and re-checked in check_framing, so the allocation is bounded by limits.header_bytes per stream; with many concurrent streams it is bounded by limits.concurrency. Worth keeping per-token work small and not adding parsers that amplify the decoded size.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-jh7r-pf92-7jp8
- https://github.com/advisories/GHSA-jh7r-pf92-7jp8
- https://github.com/traefik/traefik/releases/tag/v3.7.23
- https://github.com/traefik/traefik/releases/tag/v3.8.3
