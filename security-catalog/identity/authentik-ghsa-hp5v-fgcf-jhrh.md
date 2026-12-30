---
id: GHSA-hp5v-fgcf-jhrh
project: authentik
category: identity
published: 2026-11-25
severity: critical
cvss: 9
affected: "<= 2026.5.8; <= 2026.8.6"
fixed: 2026.5.9, 2026.8.7
class: request smuggling
relevance: high
summary: "authentik forwarded hop-by-hop headers so one request could be parsed as two, and clients could send headers meant only from trusted proxies."
---

# GHSA-hp5v-fgcf-jhrh: Request Smuggling via Forwarded Hop-by-Hop Headers

## What happened
A crafted request could be treated as two separate requests, and client-supplied headers that should only be trusted from proxies were accepted. An attacker with network access could take over other users' active sessions and, where certificate login was used, log in as any user whose certificate they held. A front proxy did not reliably stop it.

## Relevance to nauth
Directly comparable code: src/headers.rs remove_hop_by_hop removes fixed hop-by-hop headers and any named in Connection, to_upstream strips all X-Forwarded-*, Forwarded and X-Real-IP, and src/server.rs check_framing refuses Content-Length with Transfer-Encoding. Check that a client cannot use Connection to strip headers nauth itself adds afterwards (it inserts them after removal, which is correct), that HTTP/2 to HTTP/1 downgrades cannot carry Transfer-Encoding or CR/LF, and that response bodies from the upstream cannot desync the client connection (src/gateway/proxy.rs).

## References
- https://github.com/goauthentik/authentik/security/advisories/GHSA-hp5v-fgcf-jhrh
