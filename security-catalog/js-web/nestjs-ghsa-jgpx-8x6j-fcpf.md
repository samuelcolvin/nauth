---
id: GHSA-jgpx-8x6j-fcpf
project: NestJS
category: js-web
published: 2026-11-12
severity: high
cvss: unknown
affected: "@nestjs/common >= 12.0.0, < 12.5.0; @nestjs/common >= 9.3.10, < 11.2.10"
fixed: "@nestjs/common 12.5.0; @nestjs/common 11.2.10"
class: DoS
relevance: low
summary: "Process crash via many files validated at once by ParseFilePipe"
---

# GHSA-jgpx-8x6j-fcpf: Process crash via many files validated at once by ParseFilePipe

## What happened
ParseFilePipe validated all files of a multi-file upload at the same time. With FileTypeValidator, a single request carrying many small files could make the server hold enough memory to exhaust the heap and terminate the process.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/nestjs/nest/security/advisories/GHSA-jgpx-8x6j-fcpf
- https://github.com/advisories/GHSA-jgpx-8x6j-fcpf
