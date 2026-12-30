---
id: GHSA-ww76-2prx-j357
project: mod_auth_openidc
category: proxy-webserver
published: 2026-12-14
severity: medium
cvss: 5.9
affected: ">= 2.2.0, <= 2.4.20.5"
fixed: "2.4.20.6"
class: DoS (unbounded client-controlled count)
relevance: low
summary: "mod_auth_openidc: DoS when using OIDCSessionType client-cookie and sending a crafted chunk counter cookie with a logout request"
---

# GHSA-ww76-2prx-j357: DoS with OIDCSessionType client-cookie via a crafted chunk counter cookie on logout

## What happened
When clearing a chunked cookie, the module wrote one Set-Cookie per chunk announced by the client-supplied `_chunks` counter cookie, with no upper bound. A ~150 byte logout request to the redirect URI with a huge counter made the server allocate hundreds of MB and send a response with that many headers, with no session needed. It is the clearing-side counterpart of CVE-2024-24814 and affects client-cookie sessions (or server-cache with cookie fallback).

## Relevance to nauth
nauth does not chunk cookies; logout in src/gateway/login.rs appends one fixed CLEAR_COOKIE and only revokes after validating the session. The general lesson (never size a response or loop on a client-supplied count) is worth keeping in mind for nauth's own endpoints.

## References
- https://github.com/OpenIDC/mod_auth_openidc/security/advisories/GHSA-ww76-2prx-j357
- https://github.com/OpenIDC/mod_auth_openidc/commit/8b7f2161
- https://github.com/OpenIDC/mod_auth_openidc/commit/c55f6ca0
