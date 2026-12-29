---
id: CVE-2026-33871, CVE-2026-49754, CVE-2026-140329, CVE-2026-69218, CVE-2026-58226
project: "HTTP/2 CONTINUATION / HPACK resource exhaustion: Netty, Elixir Mint, http4s Ember, hpax"
category: cross-product
published: 2026-03-27
severity: high
cvss: 8.7 (CVE-2026-33871); 8.2 (CVE-2026-49754, CVE-2026-140329); 7.5 (CVE-2026-69218); CVE-2026-58226 unknown
affected: Netty < 4.1.132.Final / 4.2.10.Final; Mint (Elixir) client; http4s < 0.23.35 and 1.0.0-M47; hpax
fixed: Netty 4.1.132.Final, 4.2.10.Final; http4s 0.23.35, 1.0.0-M47; Mint per GHSA-2p26-p43x-fhp8 and GHSA-3c5g-5rm7-34j5
class: HTTP/2 header-block accumulation DoS
relevance: medium
summary: "2026 saw repeated CONTINUATION-flood variants: zero-byte frames bypassing size limits, unbounded header-block buffering, and fragment accounting that pinned whole socket reads"
---

# HTTP/2 CONTINUATION flood variants in 2026

## What happened
The 2024 CONTINUATION-flood class kept producing CVEs in 2026. Netty (CVE-2026-33871, 2026-03-27) had no limit on the number of CONTINUATION frames and zero-byte frames bypassed its size limits, exhausting CPU. Elixir Mint (CVE-2026-49754, 2026-06-02) buffered header-block fragments without END_HEADERS indefinitely; its fix was then found incomplete (CVE-2026-140329, 2026-12-12) because each counted fragment was a sub-binary that kept the whole socket read alive, so memory use far exceeded the counted bytes. http4s Ember (CVE-2026-69218, 2026-09-15) buffered HEADERS/PUSH_PROMISE plus CONTINUATION without a bound. hpax (CVE-2026-58226, December 2026) had unbounded HPACK integer decoding causing CPU DoS. A claim by one blog that nginx, HAProxy and Caddy received CVE-2026-1147 to 1149 for a CONTINUATION desync was checked and is false: those ids belong to unrelated products.

## Relevance to nauth
nauth relies on the h2 crate (via hyper) for frame handling and sets `max_header_list_size`. The lessons to test are: a flood of zero-length CONTINUATION frames (count, not just bytes), a header block that never ends, and that memory accounting reflects real allocations rather than counted bytes. A fuzz/PoC run against nauth's listener with h2spec-style frames would confirm the h2 version in Cargo.lock is not affected; also check nauth's own hyper client to the upstream is HTTP/1.1 only (proxy.rs), so the client-side variants (Mint) do not apply.

## References
- https://github.com/netty/netty/security/advisories/GHSA-w9fj-cfpg-grvv
- https://github.com/elixir-mint/mint/security/advisories/GHSA-2p26-p43x-fhp8
- https://github.com/elixir-mint/mint/security/advisories/GHSA-3c5g-5rm7-34j5
- https://cna.erlef.org/cves/CVE-2026-49754.html
- https://github.com/http4s/http4s/security/advisories/GHSA-cp4q-fqw9-4hf6
- https://github.com/advisories/GHSA-jj2p-32j7-whj2
- https://www.cve.org/CVERecord?id=CVE-2026-1147
