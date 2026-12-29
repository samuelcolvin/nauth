---
id: CVE-2026-69243
project: WebSocket upgrade request smuggling (aiohttp server)
category: research
published: 2026-08-03
severity: medium
cvss: 6.3
affected: aiohttp < 3.14.2
fixed: aiohttp 3.14.2
class: HTTP request smuggling via Upgrade
relevance: medium
summary: "A WebSocket upgrade request carrying a body made the parser switch protocols early, so the body was read as a new request"
---

# Request smuggling through a WebSocket upgrade with a body

## What happened
aiohttp's HTTP parser could switch into WebSocket mode before it had read the body of the upgrade request, so the leftover bytes were parsed as a new HTTP request (CVE-2026-69243, fixed in 3.14.2). A public PoC hides `GET /admin` in the body of an upgrade request. The suggested proxy-side mitigation is to drop upgrade requests that carry a non-zero Content-Length or chunked body, since legitimate WebSocket handshakes have none.

## Relevance to nauth
nauth forwards upgrade requests to the upstream with `Connection: upgrade` and `Upgrade` re-added (proxy.rs, headers.rs) and splices the two connections after the upstream's 101. If the upstream is an aiohttp (or similar) server, a body on the upgrade request forwarded by nauth could be interpreted by the upstream as a second request that never passed nauth's checks, and its response would flow back over the spliced connection. Test: does nauth forward a body on a GET with `Upgrade: websocket`? Rejecting upgrade requests with a body, or with Content-Length/Transfer-Encoding, is cheap.

## References
- https://github.com/aio-libs/aiohttp/security/advisories/GHSA-mfx4-hv73-q22v
- https://github.com/aio-libs/aiohttp/pull/13017
- https://github.com/JVBotelho/cve-2026-69243-poc-aiohttp-smuggling
