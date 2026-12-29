---
id: GHSA-96h4-vgxj-gvm2
project: NestJS
category: js-web
published: 2026-09-30
severity: medium
cvss: 6.5 (CVSS v3)
affected: "@nestjs/microservices < 11.2.5; @nestjs/microservices >= 12.0.0, < 12.0.3"
fixed: "@nestjs/microservices 11.2.5; @nestjs/microservices 12.0.3"
class: DoS
relevance: low
summary: "Nest: Unbounded memory growth in the NestJS TCP microservice transport"
---

# GHSA-96h4-vgxj-gvm2: Nest: Unbounded memory growth in the NestJS TCP microservice transport

## What happened
A peer that can open a TCP connection to a NestJS microservice using the built-in TCP transport can make the server process allocate memory without limit, on either side of the connection, until the process is killed by the OS or by its container memory limit. No authentication, no credentials, and no valid message are required. Applications are affected only if they start a microservice with Transport.TCP and the transport's port is reachable by an untrusted peer.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/advisories/GHSA-96h4-vgxj-gvm2
- https://github.com/nestjs/nest/security/advisories/GHSA-96h4-vgxj-gvm2
- https://github.com/nestjs/nest/pull/17746
- https://github.com/nestjs/nest/pull/17749
- https://github.com/nestjs/nest/commit/6ca2dd894a6ff964d318724f363061652e822920
- https://github.com/nestjs/nest/commit/781843ac98d429fe1d541c52c7126850be5989a7
- https://github.com/nestjs/nest/commit/dee4ed4dbc2e18e1e722619927647f5441dfe812
- https://github.com/nestjs/nest/releases/tag/v11.2.5
