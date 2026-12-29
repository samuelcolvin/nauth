---
id: RUSTSEC-2026-0194
project: quick-xml
category: nauth-dependency
published: 2026-06-29
severity: unknown
cvss: unknown
affected: "<0.41.0"
fixed: "0.41.0"
class: algorithmic complexity DoS (XML)
relevance: low
summary: "quick-xml before 0.41.0 checked duplicate attributes in O(n^2); locked 0.42.0 (via object_store) is fixed"
---

# RUSTSEC-2026-0194: Quadratic duplicate-attribute check on start tags

## What happened
With the default duplicate-attribute check, quick-xml compared each attribute name on a start tag against every earlier one, so a tag with many attributes cost quadratic CPU. Any code iterating attributes of untrusted XML could be slowed down. Fixed in 0.41.0.

## Relevance to nauth
quick-xml 0.42.0 is locked, through object_store 0.14.3 parsing S3/Azure XML responses; it is fixed. The input comes from the configured object store, not from clients. (Locked version: 0.42.0.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0194.html
- https://crates.io/crates/quick-xml
- https://github.com/tafia/quick-xml/issues/969
- https://github.com/tafia/quick-xml/pull/971
- https://github.com/tafia/quick-xml/commit/07f3db8343cf152f5bc3483ef5b3164582489bea
- https://osv.dev/vulnerability/RUSTSEC-2026-0194
