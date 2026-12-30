---
id: GHSA-4hf6-8r46-w7f5
project: mod_auth_openidc
category: proxy-webserver
published: 2026-12-09
severity: low
cvss: 3.1
affected: ">= 2.4.20.3, <= 2.4.20.5"
fixed: "2.4.20.6"
class: use of dangling stack pointer / information leak
relevance: low
summary: "mod_auth_openidc: OIDCPassClaimsAs ... none passes integer claims from a dangling stack buffer (appinfo.c)"
---

# GHSA-4hf6-8r46-w7f5: OIDCPassClaimsAs ... none passes integer claims from a dangling stack buffer

## What happened
With the `none` claim encoding, integer claims such as iat were formatted into a stack buffer whose pointer was stored in the header/env table without copying, so the value read later came from a dead stack frame. Applications saw garbage bytes, which could expose leftover stack memory in request headers or crash the process.

## Relevance to nauth
nauth serializes claims into one signed JWT with serde (src/gateway/identity.rs) rather than per-claim headers; memory-safety issue with no analogue.

## References
- https://github.com/OpenIDC/mod_auth_openidc/security/advisories/GHSA-4hf6-8r46-w7f5
