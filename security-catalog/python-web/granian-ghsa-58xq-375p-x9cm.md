---
id: GHSA-58xq-375p-x9cm
project: granian
category: python-web
published: 2026-11-04
severity: high
cvss: 7.5
affected: "<= 2.8.5"
fixed: "2.8.6"
class: DoS (panic / process abort)
relevance: medium
summary: "Granian RSGI WebSocket rejection path aborts worker process via invalid default close status"
---

# GHSA-58xq-375p-x9cm: Granian RSGI WebSocket rejection path aborts worker process via invalid default close status

## What happened
On an RSGI server with WebSockets enabled, if the app returned without accepting or closing a WebSocket, Granian rejected it with status 0. Building a response with status 0 failed and unwrap() panicked, and with panic=abort the worker process died. One unauthenticated upgrade request to any non-WebSocket endpoint was enough.

## Relevance to nauth
Same Rust bug class as could exist in nauth: building an http::Response with an unvalidated status and unwrapping. With `upstream.websockets` on, nauth proxies WebSocket upgrades to the upstream after authentication (`headers::is_websocket_upgrade`, src/gateway/proxy.rs), passing frames through without size limits, so it does not filter this; it only narrows the attacker to signed-in users unless the path is public.

## References
- https://github.com/emmett-framework/granian/security/advisories/GHSA-58xq-375p-x9cm
