---
id: GHSA-q5wq-qfpc-x3pf
project: NestJS
category: js-web
published: 2026-12-16
severity: medium
cvss: 6.5 (CVSS v3)
affected: "@nestjs/microservices >= 12.0.0, < 12.7.0; @nestjs/microservices < 11.2.13"
fixed: "@nestjs/microservices 12.7.0; @nestjs/microservices 11.2.13"
class: DoS
relevance: low
summary: "Unbounded concurrent message handling in the TCP microservice transport"
---

# GHSA-q5wq-qfpc-x3pf: Unbounded concurrent message handling in the TCP microservice transport

## What happened
The TCP microservice server did not effectively limit how many messages of a single connection were handled at once. A peer that sent a large number of small messages could make the server allocate memory until the process ran out of heap and terminated.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/nestjs/nest/security/advisories/GHSA-q5wq-qfpc-x3pf
- https://github.com/advisories/GHSA-q5wq-qfpc-x3pf
