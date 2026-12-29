---
id: GHSA-p7c7-7c47-pwch
project: envoy
category: proxy-webserver
published: 2026-06-23
severity: high
cvss: 7.5
affected: "<1.39"
fixed: 1.35.13 1.36.9 1.37.5 1.38.3
class: DoS (HTTP/3 memory)
relevance: low
summary: "Denial-of-Service Attack Against the HTTP/3 Stack via QPACK Blocked Decoding"
---

# GHSA-p7c7-7c47-pwch: HTTP/3 DoS via QPACK blocked decoding

## What happened
In QUICHE, which Envoy uses for HTTP/3, header bytes for a QPACK block waiting on dynamic table inserts were credited back to the flow-control window while still being kept in a decoder buffer. A peer could keep sending blocked header blocks and grow memory without limit, exhausting the proxy. Reported publicly as google/quiche issue 105.

## Relevance to nauth
nauth does not speak HTTP/3 (server.rs serves HTTP/1.1 and HTTP/2 through hyper-util auto::Builder). Not applicable.

## References
- https://github.com/envoyproxy/envoy/security/advisories/GHSA-p7c7-7c47-pwch
- https://github.com/advisories/GHSA-p7c7-7c47-pwch
- https://github.com/google/quiche/issues/105
