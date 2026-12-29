---
id: GHSA-c8fr-c7pf-58pf
project: NestJS
category: js-web
published: 2026-11-12
severity: high
cvss: unknown
affected: "@nestjs/platform-express >= 12.0.0, < 12.5.0; @nestjs/platform-express < 11.2.10; @nestjs/platform-node >= 12.3.0, < 12.5.0"
fixed: "@nestjs/platform-express 12.5.0; @nestjs/platform-express 11.2.10; @nestjs/platform-node 12.5.0"
class: DoS
relevance: low
summary: "Process crash via a multipart request with many fields on the Express and Node adapters"
---

# GHSA-c8fr-c7pf-58pf: Process crash via a multipart request with many fields on the Express and Node adapters

## What happened
The upload interceptors of the Express and Node adapters set no default limit on the number of parts in a multipart request. A single request of a few megabytes could make the server allocate memory until the process ran out of heap and terminated.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/nestjs/nest/security/advisories/GHSA-c8fr-c7pf-58pf
- https://github.com/advisories/GHSA-c8fr-c7pf-58pf
