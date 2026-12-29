---
id: GHSA-cjcg-cxmh-9wcr
project: praxis-proxy
category: http-libraries
published: 2026-10-02
severity: high
cvss: 7.5
affected: "<0.5.2"
fixed: "0.5.2"
class: HTTP/2 protocol handling / DoS
relevance: medium
summary: "praxis-proxy: Praxis affected by HTTP/2 Bomb; fixed in 0.5.2"
---

# GHSA-cjcg-cxmh-9wcr: Praxis affected by HTTP/2 Bomb

## What happened
The praxis-proxy crate was found to have this flaw: praxis affected by HTTP/2 Bomb. Affected versions: <0.5.2; fixed in 0.5.2. A remote client can usually trigger HTTP/2 flaws of this kind cheaply over a single connection, exhausting memory or CPU, crashing the server or confusing routing.

## Relevance to nauth
nauth is a reverse proxy built on hyper 1.13.1 (HTTP/1.1 and HTTP/2, server and client) with h2 0.4.21, serving HTTP/2 through hyper-util's auto server. This project's code is not used, but the attack class applies to h2; nauth's src/server.rs sets HTTP/2 limits, which should be checked against this pattern.

## References
- https://github.com/advisories/GHSA-cjcg-cxmh-9wcr
- https://github.com/praxis-proxy/praxis/security/advisories/GHSA-cjcg-cxmh-9wcr
- https://github.com/praxis-proxy/praxis/commit/2bb7b29d6992fc2d8045628475912d734e6bee97
- https://access.redhat.com/security/vulnerabilities/RHSB-2026-007
- https://blog.calif.io/p/codex-discovered-a-hidden-http2-bomb
- https://osv.dev/vulnerability/GHSA-cjcg-cxmh-9wcr
