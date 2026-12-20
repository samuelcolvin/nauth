---
id: RUSTSEC-2026-0097, GHSA-cq8v-f236-94qc
project: rand
category: nauth-dependency
published: 2026-04-09
severity: low
cvss: unknown
affected: >=0.7.0, <0.8.6; >=0.9.0, <0.9.3; >=0.10.0, <0.10.1
fixed: 0.8.6, 0.9.3, 0.10.1
class: unsoundness
relevance: low
summary: "rand was unsound when a custom logger called rand::rng() during reseeding; fixed in 0.8.6/0.9.3/0.10.1, locked 0.9.5 and 0.10.5 are fixed"
---

# RUSTSEC-2026-0097: rand unsound with a custom logger using rand::rng()

## What happened
With the `log` and thread-RNG features on, a custom logger that itself used `rand::rng()` while `ThreadRng` was reseeding could cause undefined behaviour through re-entrant access. The conditions are narrow. Fixed in 0.8.6, 0.9.3 and 0.10.1.

## Relevance to nauth
rand 0.9.5 (governor, opentelemetry_sdk, tungstenite) and 0.10.5 (logfire, object_store) are locked; both are fixed, and nauth installs no custom `log` logger that calls rand. (Locked versions: 0.9.5, 0.10.5.)

## References
- https://rustsec.org/advisories/RUSTSEC-2026-0097.html
- https://github.com/rust-random/rand/pull/1763
- https://github.com/rust-random/rand
- https://crates.io/crates/rand
- https://github.com/advisories/GHSA-cq8v-f236-94qc
- https://osv.dev/vulnerability/RUSTSEC-2026-0097
