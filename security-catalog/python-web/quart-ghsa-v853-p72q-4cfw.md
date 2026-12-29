---
id: GHSA-v853-p72q-4cfw
project: quart
category: python-web
published: 2026-10-05
severity: high
cvss: 7.5
affected: "= 0.23.0"
fixed: "0.23.1"
class: information disclosure (logging request bodies)
relevance: medium
summary: "Quart leaks raw request body (incl. plaintext passwords) to stdout via stray debug print in Body.__await__"
---

# GHSA-v853-p72q-4cfw: Quart leaks raw request body (incl. plaintext passwords) to stdout via stray debug print in Body.__await__

## What happened
Quart 0.23.0 shipped a leftover print(data) in Body.__await__, so every awaited request body, including plaintext passwords and CSRF tokens in form posts, was written to stdout and from there to logs.

## Relevance to nauth
nauth cannot prevent upstream logging, but it removes its own session cookie and Authorization header before forwarding (src/headers.rs to_upstream), so nauth credentials are not in what the upstream sees. Request bodies still pass through.

## References
- https://github.com/advisories/GHSA-v853-p72q-4cfw
- https://github.com/pallets/quart/security/advisories/GHSA-v853-p72q-4cfw
- https://github.com/pallets/quart/commit/e8eb3b8a0cb98e7574bf3841312fc7f96883d055
- https://github.com/pallets/quart/releases/tag/0.23.1
