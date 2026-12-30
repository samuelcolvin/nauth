---
id: GHSA-ggm8-cv6q-2c35
project: SvelteKit
category: js-web
published: 2026-11-25
severity: high
cvss: unknown
affected: "@sveltejs/kit >= 3.0.0-next.11, <= 3.4.0"
fixed: "@sveltejs/kit 3.4.1"
class: DoS
relevance: medium
summary: "Stack trace handling in production can be made to read arbitrary server files, enabling DoS"
---

# GHSA-ggm8-cv6q-2c35: Stack trace handling in production can be made to read arbitrary server files, enabling DoS

## What happened
In production on Node.js-compatible runtimes, SvelteKit applies source maps to the stack traces of unexpected server errors before passing them to handleError. The stack trace was parsed in a way that let text from the error message be treated as stack frames, which caused SvelteKit to synchronously read files at attacker-chosen paths on the server. Reading certain special files blocks the event loop and exhausts the server's memory, crashing the process. File contents are not returned in the response.

## Relevance to nauth
With `upstream.websockets` on, nauth proxies WebSocket upgrades by splicing the two upgraded connections (src/gateway/proxy.rs `splice`), so the same handling questions (Origin, failed or rejected upgrades, half-open sockets) apply to its own upgrade path. Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/sveltejs/kit/security/advisories/GHSA-ggm8-cv6q-2c35
- https://github.com/advisories/GHSA-ggm8-cv6q-2c35
