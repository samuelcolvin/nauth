---
id: GHSA-26q8-h657-pf84
project: Bun
category: js-web
published: 2026-10-23
severity: high
cvss: unknown
affected: bun < 1.4.4
fixed: bun 1.4.4
class: TLS / certificate validation
relevance: medium
summary: "Bundled root certificates trust compromised eMudhra (emSign) intermediate CAs"
---

# GHSA-26q8-h657-pf84: Bundled root certificates trust compromised eMudhra (emSign) intermediate CAs

## What happened
Bun's bundled root certificates included emSign ECC Root CA - G3. Eight eMudhra (emSign) intermediate CAs were revoked for key compromise in October 2026, and the six of them that issue TLS certificates chain to that root. Bun 1.4.3 and earlier accept certificates issued by those intermediates. The private keys have been independently recovered by multiple people and some have been disclosed publicly, so any attacker in the network path can impersonate any TLS server to Bun.

## Relevance to nauth
This is a bug in the Bun runtime itself; nauth is a separate Rust binary and is not affected. It matters only when the upstream runs on Bun, where nauth forwards requests to it but does not filter bodies or most headers.

## References
- https://github.com/oven-sh/bun/security/advisories/GHSA-26q8-h657-pf84
- https://github.com/advisories/GHSA-26q8-h657-pf84
