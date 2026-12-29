---
id: CVE-2026-12523, CVE-2025-64702
project: "Header Accordions (FoxIO): QPACK amplification in HTTP/3 stacks"
category: cross-product
published: 2026-10-20
severity: high
cvss: 7.5 (CVE-2026-12523); 5.3 (CVE-2025-64702)
affected: Cloudflare quiche < 0.29.3, quic-go < 0.57.0, lsquic < 4.9.0, Wireshark, Bun 1.4.3, aioquic/mitmproxy, hyperium h3 (unfixed at disclosure)
fixed: quiche 0.29.3; quic-go 0.57.0; lsquic 4.9.0; Wireshark 4.6.2/4.4.12; others unfixed at disclosure
class: HTTP/3 QPACK decompression amplification DoS
relevance: low
summary: "Small QPACK HEADERS frames expand to huge decoded header sets (up to ~4000:1) in 7 of 10 HTTP/3 stacks, including hyperium h3"
---

# Header Accordions: QPACK amplification attacks against HTTP/3 servers

## What happened
FoxIO published on 2026-10-20 two QPACK amplification variants: one frame carrying about 160,000 distinct header names, and one large dynamic-table entry referenced thousands of times with 1-byte references, each forcing a fresh allocation. Many stacks only checked the compressed size or ignored per-field overhead; the worst ratio was about 4000:1 in Bun. Seven of ten tested implementations were vulnerable; quiche (CVE-2026-12523, published 2026-07-14), quic-go (CVE-2025-64702, published December 2025), lsquic and Wireshark were patched, while Bun, aioquic/mitmproxy and the Rust `h3` crate were not at publication. The fix is a cumulative decoded-size budget that counts per-field overhead.

## Relevance to nauth
nauth's README and plan describe HTTP/1.1 and HTTP/2 only; Cargo.toml enables hyper http1/http2 and no QUIC stack, so nauth is not directly exposed. If HTTP/3 is ever added (likely via hyperium `h3`), this research says to set `max_field_section_size` and enforce a decoded budget that includes per-field overhead. The same per-field-overhead lesson applies to the HTTP/2 HPACK path (see research-http2-bomb-hpack-window-stall.md).

## References
- https://foxio.io/blog/header-accordions-qpack-amplification-attacks-against-http-3-servers
- https://github.com/cloudflare/quiche/security/advisories/GHSA-4fgf-9xrr-88gf
- https://github.com/quic-go/quic-go/security/advisories/GHSA-g754-hx8w-x2g6
- https://thehackernews.com/2026/10/new-qpack-flaws-can-crash-http3-servers.html
