---
id: CVE-2026-49975, CVE-2026-47774, CVE-2026-49160
project: "HTTP/2 Bomb (Calif): nginx, Apache httpd, Microsoft IIS/HTTP.sys, Envoy, Cloudflare Pingora"
category: cross-product
published: 2026-06-02
severity: high
cvss: 7.5 (CVE-2026-47774, CVE-2026-49160); unknown for CVE-2026-49975
affected: Apache httpd 2.4.17-2.4.67; nginx before 1.29.8; Envoy before 1.35.11/1.36.7/1.37.3/1.38.1; Windows HTTP.sys; Pingora (unpatched at disclosure)
fixed: nginx 1.29.8 (max_headers); mod_http2 2.0.41; Envoy 1.35.11, 1.36.7, 1.37.3, 1.38.1; Microsoft June 2026 updates
class: HTTP/2 memory exhaustion DoS (HPACK amplification + flow-control stall)
relevance: high
summary: "1-byte HPACK indexed references plus a zero flow-control window pin 70-4000 bytes of server memory per wire byte; cookie crumbs bypass header-count caps"
---

# HTTP/2 Bomb: HPACK indexed-reference bomb combined with a window stall

## What happened
Calif reported on 2026-06-02 an HTTP/2 DoS found with OpenAI Codex that chains two old ideas. The attacker inserts one header into the HPACK dynamic table and then sends thousands of 1-byte indexed references to it; each reference makes the server allocate roughly 70 bytes (nginx, IIS, Pingora) to about 4,000 bytes (Apache httpd, Envoy), while the decoded header list stays small enough to pass size limits. The attacker then advertises a zero flow-control window and trickles 1-byte WINDOW_UPDATE frames so the response never completes and the allocations stay pinned. Servers that cap header count can be bypassed by splitting `Cookie` into many crumbs, which RFC 9113 section 8.2.3 allows. Apache's fix is CVE-2026-49975; Envoy fixed the cookie-size/HPACK amplification as CVE-2026-47774; secondary coverage maps Microsoft's HTTP.sys HTTP/2 resource-consumption fix CVE-2026-49160 to the same research.

## Relevance to nauth
nauth terminates HTTP/2 with hyper/h2 and sets `max_header_list_size` from `limits.header_bytes` (server.rs), and also counts header bytes itself, but both measure decoded size, not the number of fields or per-field allocation overhead, and nothing obviously bounds how long a stream can sit with a zero window. Test with a PoC that sends many indexed references and many cookie crumbs while holding the window at zero, and watch nauth's RSS; consider a header-count cap (counting cookie crumbs), a per-connection memory budget and a stalled-stream timeout. Also check whether the h2 crate version in Cargo.lock has any related fix.

## References
- https://blog.calif.io/p/codex-discovered-a-hidden-http2-bomb
- https://httpd.apache.org/security/vulnerabilities_24.html
- https://github.com/envoyproxy/envoy/security/advisories/GHSA-22m2-hvr2-xqc8
- https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-49160
- https://thehackernews.com/2026/06/new-http2-bomb-vulnerability-allows.html
- https://www.cve.org/CVERecord?id=CVE-2026-49975
- https://www.cve.org/CVERecord?id=CVE-2026-47774
