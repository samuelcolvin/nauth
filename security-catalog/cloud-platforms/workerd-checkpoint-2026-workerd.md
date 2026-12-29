---
id: CHECKPOINT-2026-WORKERD (no CVEs assigned)
project: Cloudflare Workers runtime (workerd)
category: cloud-platforms
published: 2026-08-07
severity: critical
cvss: unknown
affected: workerd before v1.20260619.1
fixed: workerd v1.20260619.1 (Cloudflare's managed Workers fixed in production)
class: memory safety / sandbox escape
relevance: low
summary: "Use-after-frees in node:zlib and HTMLRewriter, URLPattern OOB reads and a Durable Objects SQL authorizer bypass in workerd"
---

# CHECKPOINT-2026-WORKERD: Check Point: five workerd native-code vulnerabilities (Code Mode and Workers)

## What happened
Check Point Research reported five bugs in workerd's native glue code: two out-of-bounds reads in URLPattern, use-after-frees in node:zlib (deflateParams) and HTMLRewriter, and a Durable Objects SQLite authorizer bypass leading to arbitrary deserialization. Cloudflare rated the zlib and HTMLRewriter bugs Critical; chained from a prompt injection in Cloudflare Code Mode they gave native code execution, and the URLPattern bugs raised cross-tenant read concerns. The bugs were reported via HackerOne from February 2026, presented at Black Hat USA in August, and no CVEs were assigned.

## Relevance to nauth
nauth does not run on workerd, so it is not affected; it only matters if nauth's upstream is a self-hosted workerd process, which must be at v1.20260619.1 or later.

## References
- https://research.checkpoint.com/2026/when-agentic-glue-melts/
- https://ctipilot.ch/entries/2026-08-08/cloudflare-workerd-glue-memory-corruption-sandbox-escape/
