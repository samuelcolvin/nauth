---
id: GHSA-xg89-7mxm-hc49
project: Koa
category: js-web
published: 2026-12-17
severity: high
cvss: 7.5 (CVSS v3)
affected: koa >= 3.0.0, <= 3.3.0
fixed: koa 3.3.1
class: DoS
relevance: low
summary: "HEAD responses end without cancelling a web ReadableStream or Response body, so streaming and proxy routes leak until OOM"
---

# GHSA-xg89-7mxm-hc49: HEAD responses end without cancelling a web ReadableStream or Response body, so streaming and proxy routes leak until OOM

## What happened
Koa 3 accepts a web ReadableStream or a Response as ctx.body. @koa/router answers HEAD with the GET route. In lib/application.js, respond() has this branch: For a Node stream body, Koa's completion handling destroys the stream when the response finishes. A web ReadableStream or Response body has no such cleanup: nothing reads it and nothing calls cancel() on it. Its producer keeps running after the HEAD response is sent.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/koajs/koa/security/advisories/GHSA-xg89-7mxm-hc49
- https://github.com/advisories/GHSA-xg89-7mxm-hc49
