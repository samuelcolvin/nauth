---
id: GHSA-jx4h-j67c-r3cr
project: multipart
category: python-web
published: 2026-11-28
severity: low
cvss: unknown
affected: "<= 2.0.0"
fixed: "2.0.1"
class: DoS (header folding)
relevance: low
summary: "Whitespace header folding bypasses multipart's size and count limits and exhausts CPU"
---

# GHSA-jx4h-j67c-r3cr: Whitespace header folding bypasses multipart's size and count limits and exhausts CPU

## What happened
In non-strict mode the parser accepted obsolete folded header lines in multipart segments, and an attacker could send unlimited empty or whitespace continuation lines that bypassed size and count limits and consumed CPU.

## Relevance to nauth
nauth forwards request bodies to the upstream without a size cap of its own (the limits in src/config.rs cover header bytes, concurrency and timeouts), so it does not shield an upstream from this; only authenticated users reach non-public paths, which narrows who can trigger it.

## References
- https://github.com/defnull/multipart/security/advisories/GHSA-jx4h-j67c-r3cr
