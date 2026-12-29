---
id: cloudflare-workers-remote-spectre-revisit
project: Cloudflare Workers
category: cloud-platforms
published: 2026-08-19
severity: unknown
cvss: unknown
affected: unknown
fixed: Mitigated by Cloudflare
class: side channel / tenant isolation
relevance: low
exploited: "no"
summary: "Cloudflare described new remote Spectre primitives against Workers, including co-location and remote timers, and the mitigations it deployed."
---

# cloudflare-workers-remote-spectre-revisit: Remote Spectre attacks on Workers reassessed

## What happened
Cloudflare reassessed remote Spectre attacks on its Workers isolates during 2024 and 2025 and published the details in August 2026: Spectre gadgets, remote timers and ways to achieve co-location with a victim Worker. The post explains the mitigations added to keep one tenant from reading another tenant's memory.

## Relevance to nauth
Low: nauth is a single-tenant process. The relevant lesson is that secrets held in memory (NAUTH_SECRET-derived keys) should not share a process with untrusted code.

## References
- https://blog.cloudflare.com/revisiting-spectre-attacks-on-workers/
