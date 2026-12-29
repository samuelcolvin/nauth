---
id: RUSTSEC-2026-0195
project: quick-xml
category: nauth-dependency
published: 2026-06-29
severity: unknown
cvss: unknown
affected: "<0.41.0"
fixed: "0.41.0"
class: memory exhaustion (XML)
relevance: low
summary: "quick-xml before 0.41.0 allocated for every xmlns declaration before the caller could reject a tag; locked 0.42.0 is fixed"
---

# RUSTSEC-2026-0195: Unbounded namespace-declaration allocation in NsReader

## What happened
`NsReader` recorded every `xmlns` declaration on a start tag in internal buffers before handing the event to the caller, using roughly three times the tag size in heap with no cap. Callers that limited input size could still see memory amplification. Fixed in 0.41.0.

## Relevance to nauth
quick-xml 0.42.0 is locked via object_store and is fixed; XML input comes only from the operator's object store. (Locked version: 0.42.0.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0195.html
- https://crates.io/crates/quick-xml
- https://github.com/tafia/quick-xml/issues/970
- https://github.com/tafia/quick-xml/commit/7ca25266e94987210daa864889ab15c9332c8a2a
- https://osv.dev/vulnerability/RUSTSEC-2026-0195
