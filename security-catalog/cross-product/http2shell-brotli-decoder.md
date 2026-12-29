---
id: CVE-2026-111497
project: "HTTP2Shell: Google Brotli decoder (Node.js, Python, Bun, Envoy, curl, Go ports and others)"
category: cross-product
published: 2026-10-22
severity: critical
cvss: 9.2
affected: Google Brotli 1.0.3 through 1.2.0 and software embedding its decoder
fixed: Patched Brotli releases; Node.js October 2026 security releases; andybalholm/brotli 1.2.7; Bun 1.4.4; others per vendor
class: Out-of-bounds write in decompression (pre-auth RCE)
relevance: low
summary: "An out-of-bounds write in the Brotli decoder let a crafted br stream corrupt memory in any server or client that decodes untrusted Brotli, branded HTTP2Shell by Aikido"
---

# HTTP2Shell: Brotli decoder out-of-bounds write

## What happened
CVE-2026-111497 (2026-10-22) is a buffer overflow in Google Brotli's decoder (c/dec/decode.c) in versions 1.0.3 through 1.2.0 that lets a crafted Brotli stream corrupt decoder state, leak memory or potentially execute code. Aikido first tracked it as Node2Shell and Python2Shell and renamed it HTTP2Shell on 2026-10-23 because many HTTP stacks decode Brotli request or response bodies; fixes shipped for Node.js, Bun, Envoy, Istio, .NET, Python packages, brotli4j and Linux distributions. Default Apache and nginx were reported unaffected because they only compress.

## Relevance to nauth
Cargo.toml shows no Brotli or content-decoding dependency in nauth: reqwest is built without `brotli`/`gzip` features and nauth streams request and response bodies without decoding them, so nauth itself should not be exposed. Check `cargo tree` for any transitive brotli decoder (for example via tower-http) after dependency updates. Upstream applications behind nauth (Node or Python) may decode Brotli request bodies; nauth passes `Content-Encoding` through untouched, so it gives no protection there.

## References
- https://www.cve.org/CVERecord?id=CVE-2026-111497
- https://nodejs.org/en/blog/vulnerability/october-2026-security-releases
- https://github.com/andybalholm/brotli/releases/tag/v1.2.7
- https://strobes.co/blog/http2shell-brotli-rce-cve-2026-111497/
