---
id: GHSA-w9wp-h8wv-79jx, CVE-2026-48504
project: opentelemetry_sdk
category: nauth-dependency
published: 2026-06-25
severity: medium
cvss: 5.3
affected: "<0.32.1"
fixed: "0.32.1"
class: header parsing resource exhaustion
relevance: low
summary: "opentelemetry_sdk before 0.32.1 parsed oversized baggage headers without the W3C limits; locked 0.33.1 is fixed"
---

# GHSA-w9wp-h8wv-79jx: Unbounded allocation in W3C Baggage propagation

## What happened
`BaggagePropagator::extract_with_context` parsed an incoming `baggage` header in full before applying the SDK's storage limits, so a very large header cost CPU and short-lived allocations per request. The fix enforces the W3C limits (64 members, 8192 bytes) before parsing. Fixed in 0.32.1.

## Relevance to nauth
opentelemetry_sdk 0.33.1 is locked and fixed. A grep of src/ finds no baggage propagator in nauth, so inbound baggage headers are not parsed anyway. (Locked version: 0.33.1.)

## References
- https://github.com/open-telemetry/opentelemetry-rust/security/advisories/GHSA-w9wp-h8wv-79jx
- https://github.com/open-telemetry/opentelemetry-rust
- https://github.com/advisories/GHSA-w9wp-h8wv-79jx
- https://osv.dev/vulnerability/GHSA-w9wp-h8wv-79jx
