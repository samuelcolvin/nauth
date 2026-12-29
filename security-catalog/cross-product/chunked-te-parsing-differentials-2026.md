---
id: CVE-2026-33870, CVE-2026-42585, CVE-2026-2332, CVE-2026-150577, CVE-2026-96458, CVE-2026-82672, CVE-2026-66338
project: "Chunked / Transfer-Encoding parser differentials: Netty, Jetty, Apache Traffic Server, Eclipse Grizzly, Elixir Mint, libsoup"
category: cross-product
published: 2026-03-27
severity: critical
cvss: 10.0 CNA / 7.8 (CVE-2026-150577); 8.3 (CVE-2026-96458); 7.5 (CVE-2026-33870); 7.4 (CVE-2026-2332); 6.5 (CVE-2026-42585); 6.3 (CVE-2026-82672); 5.4 (CVE-2026-66338)
affected: Netty < 4.1.132/4.2.10 and < 4.1.133/4.2.13; Jetty 12.0.0-12.0.32, 12.1.0-12.1.6 and others; ATS 9.2.15-9.2.16, 10.1.4-10.1.5, 10.2.0-10.2.1; Grizzly < 4.1.0, 5.x < 5.0.3; Mint; libsoup
fixed: Netty 4.1.133.Final / 4.2.13.Final; ATS 9.2.17, 10.2.2; Grizzly 4.1.0, 5.0.3; Jetty per GHSA-355h-qmc2-wpwf
class: HTTP request smuggling (chunked framing differential)
relevance: medium
summary: "A year of funky-chunks follow-ups: CRLF inside quoted chunk extensions, lax TE matching (chunkedX), duplicate TE lines treated as bodyless, permissive chunk-size syntax"
---

# Chunked transfer-encoding parsing differentials (2026 CVE cluster)

## What happened
Building on the 2025 "funky chunks" research, many HTTP/1.1 parsers got smuggling CVEs in 2026. Netty (CVE-2026-33870) and Jetty (CVE-2026-2332) ended chunk-extension parsing at a CRLF inside an unterminated quoted string, so a strict front-end and the lax back-end disagree on where the chunk ends. Netty then also accepted malformed Transfer-Encoding values (CVE-2026-42585). Eclipse Grizzly (CVE-2026-96458) treated any TE value starting with "chunked" (for example "chunkedX") as chunked. Apache Traffic Server (CVE-2026-150577, 2026-12-17) treated a request with two `Transfer-Encoding: chunked` lines as having no body, so the body was parsed as further requests. Mint (CVE-2026-82672) accepted arbitrary text after the chunk size, and libsoup (CVE-2026-66338) accepted leading whitespace, plus signs and trailing junk in chunk sizes.

## Relevance to nauth
nauth parses client HTTP/1.1 with hyper and re-sends bodies to the upstream over HTTP/1.1 via hyper's client, removing `Transfer-Encoding` and other hop-by-hop headers (headers.rs) so hyper re-frames the body. The risks are hyper accepting one of these malformed forms and re-framing differently from what an attacker intended a back-end to see (nauth->upstream), or the upstream application's server (gunicorn, uvicorn, Node) being lenient when nauth sends something it considers valid. Add tests that nauth answers 400 to: unterminated quoted chunk extensions with CR/LF, `Transfer-Encoding: chunkedX`, duplicate `Transfer-Encoding: chunked` lines, TE plus CL, and chunk sizes with whitespace, `+` or trailing characters.

## References
- https://github.com/netty/netty/security/advisories/GHSA-pwqr-wmgm-9rr8
- https://github.com/netty/netty/security/advisories/GHSA-38f8-5428-x5cv
- https://github.com/jetty/jetty.project/security/advisories/GHSA-355h-qmc2-wpwf
- https://lists.apache.org/thread/cdsdplz88jyroyxxtwsp0c5333tn5xh3
- https://gitlab.eclipse.org/security/vulnerability-reports/-/work_items/867
- https://github.com/elixir-mint/mint/security/advisories/GHSA-rj5m-69wp-cxq9
- https://access.redhat.com/security/cve/CVE-2026-66338
- https://w4ke.info/2025/10/29/funky-chunks-2.html
