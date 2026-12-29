---
id: GHSA-w3hv-x4fp-6h6j
project: "@grackle-ai/server"
category: unauthenticated-requests
published: 2026-03-25
severity: high
cvss: 7.1 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N
affected: "@grackle-ai/server <= 0.70.2"
fixed: "0.70.3"
class: cross site websocket
relevance: high
summary: "Grackle's WebSocket upgrade handler accepted the session cookie without checking Origin."
---

# GHSA-w3hv-x4fp-6h6j: WebSocket upgrade checks authentication but not Origin

## What happened
The upgrade handler validated an API key or session cookie but did not look at the Origin header. A page on another origin could open a WebSocket to the local server where the browser sent the session cookie, and subscribe to session output and task events.

Mechanism: new WebSocket("ws://localhost:3000/ws") from another origin.

## Relevance to nauth
nauth passes a WebSocket upgrade only with `upstream.websockets`, only with a valid credential, and a cookie-authenticated upgrade is refused with a 403 when `Sec-Fetch-Site` or `Origin` says another origin (`Auth::forward`), since a WebSocket is not subject to CORS. Checked on the `unauthorized-text` branch (pull request 36) at commit 4390f23: an upgrade with no credential gets the 401, and `Upgrade: websocket` on a `POST` changes nothing about authentication. Open: an upgrade with the cookie and neither header is passed, as for any client that is not a browser; browsers always send `Origin` on the handshake.

## References
- https://github.com/advisories/GHSA-w3hv-x4fp-6h6j
- https://github.com/nick-pape/grackle/security/advisories/GHSA-w3hv-x4fp-6h6j
