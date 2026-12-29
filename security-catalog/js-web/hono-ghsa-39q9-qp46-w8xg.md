---
id: GHSA-39q9-qp46-w8xg
project: Hono
category: js-web
published: 2026-11-11
severity: medium
cvss: 5.3 (CVSS v3)
affected: hono >= 4.12.16, <= 4.13.17
fixed: hono 4.13.18
class: DoS
relevance: medium
summary: "`bodyLimit()` keeps every transfer chunk of a request body in memory, allowing memory exhaustion with tiny chunks"
---

# GHSA-39q9-qp46-w8xg: `bodyLimit()` keeps every transfer chunk of a request body in memory, allowing memory exhaustion with tiny chunks

## What happened
Since 4.12.16, bodyLimit() reads the whole request body before the handler runs so that the limit also applies to chunked requests. It kept every chunk delivered by the runtime as a separate array and later replayed them. A client that sends the body in very small transfer chunks makes the middleware retain millions of small arrays for a body that is within the configured limit. The memory used is many times the body size, and the process can be terminated before the handler runs.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/honojs/hono/security/advisories/GHSA-39q9-qp46-w8xg
- https://github.com/advisories/GHSA-39q9-qp46-w8xg
