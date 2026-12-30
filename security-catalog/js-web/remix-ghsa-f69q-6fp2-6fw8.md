---
id: GHSA-f69q-6fp2-6fw8
project: Remix
category: js-web
published: 2026-12-16
severity: high
cvss: 7.5 (CVSS v3)
affected: "@remix-run/node-fetch-server < 1.1.0"
fixed: "@remix-run/node-fetch-server 1.1.0"
class: DoS
relevance: medium
summary: "HTTP/2 process crash in @remix-run/node-fetch-server"
---

# GHSA-f69q-6fp2-6fw8: HTTP/2 process crash in @remix-run/node-fetch-server

## What happened
An HTTP/2 server using @remix-run/node-fetch-server can terminate when forwarding certain responses from an HTTP/1.1 upstream. An unauthenticated request to an affected endpoint can make the server unavailable. If you install remix instead of @remix-run/node-fetch-server directly, upgrade to remix@3.4.0 or later, which requires the patched version. On earlier remix 3.x releases, updating your lockfile so that @remix-run/node-fetch-server resolves to 1.1.0 or later also picks up the fix.

## Relevance to nauth
nauth terminates HTTP/2 itself and talks HTTP/1.1 to the upstream (the hyper-util client in src/gateway/proxy.rs does not enable HTTP/2), so HTTP/2-framing bugs in the app server are not reachable from clients behind nauth.

## References
- https://github.com/remix-run/remix/security/advisories/GHSA-f69q-6fp2-6fw8
- https://github.com/advisories/GHSA-f69q-6fp2-6fw8
