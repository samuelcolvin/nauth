---
id: GHSA-46qc-v7pw-4j7j
project: Elysia
category: js-web
published: 2026-10-11
severity: high
cvss: 7.5 (CVSS v3)
affected: elysia <1.4.29
fixed: elysia 1.4.30
class: DoS
relevance: low
summary: "Unbounded validation-error enumeration in Elysia allows unauthenticated Denial of Service (memory exhaustion)"
---

# GHSA-46qc-v7pw-4j7j: Unbounded validation-error enumeration in Elysia allows unauthenticated Denial of Service (memory exhaustion)

## What happened
When a body fails validation, Elysia builds its error payload by using [...Value.Errors(validator, value)] and mapping every element. An attacker controls the number of invalid elements, hence the number of errors. A few megabytes of request turn into hundreds of megabytes of allocated error objects plus a serialized response of the same order. The result is a large amplification factor and an uncatchable process OOM / DoS that takes the server down (or block it for minutes).

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/elysiajs/elysia/security/advisories/GHSA-46qc-v7pw-4j7j
- https://github.com/advisories/GHSA-46qc-v7pw-4j7j
