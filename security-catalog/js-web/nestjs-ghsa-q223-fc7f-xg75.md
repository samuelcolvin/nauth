---
id: GHSA-q223-fc7f-xg75
project: NestJS
category: js-web
published: 2026-11-12
severity: high
cvss: unknown
affected: "@nestjs/core >= 12.4.0, < 12.5.0"
fixed: "@nestjs/core 12.5.0"
class: DoS
relevance: medium
summary: "Process crash when a handler returns a stream that fails before it is read"
---

# GHSA-q223-fc7f-xg75: Process crash when a handler returns a stream that fails before it is read

## What happened
Since 12.4.0, a route handler may return a Node.js Readable stream. A stream that failed before it was read, for example fs.createReadStream() of a file that does not exist, raised an error that nothing handled, which terminated the process. A single HEAD request, or a client that disconnected before the first chunk, was enough.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/nestjs/nest/security/advisories/GHSA-q223-fc7f-xg75
- https://github.com/advisories/GHSA-q223-fc7f-xg75
