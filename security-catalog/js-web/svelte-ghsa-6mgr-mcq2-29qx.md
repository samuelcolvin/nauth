---
id: GHSA-6mgr-mcq2-29qx
project: Svelte
category: js-web
published: 2026-11-25
severity: medium
cvss: unknown
affected: svelte >= 5.33.5, <= 5.59.1
fixed: svelte 5.59.2
class: DoS
relevance: medium
summary: "Unbounded allocation in array destructuring of array-like values"
---

# GHSA-6mgr-mcq2-29qx: Unbounded allocation in array destructuring of array-like values

## What happened
When a $state or $derived declaration uses array destructuring without a rest element (for example let [first] = $derived(value)), Svelte converts the value to an array with an internal helper. If the value was a non-iterable array-like object, the helper ignored the number of elements the pattern needs and copied every element up to the object's length. During server-side rendering, an array-like value with a very large length could make the render block the event loop and exhaust memory, crashing the server process.

## Relevance to nauth
With `upstream.websockets` on, nauth proxies WebSocket upgrades by splicing the two upgraded connections (src/gateway/proxy.rs `splice`), so the same handling questions (Origin, failed or rejected upgrades, half-open sockets) apply to its own upgrade path. Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/sveltejs/svelte/security/advisories/GHSA-6mgr-mcq2-29qx
- https://github.com/advisories/GHSA-6mgr-mcq2-29qx
