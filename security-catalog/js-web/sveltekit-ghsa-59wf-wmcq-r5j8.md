---
id: GHSA-59wf-wmcq-r5j8
project: SvelteKit
category: js-web
published: 2026-11-25
severity: medium
cvss: unknown
affected: "@sveltejs/kit >= 2.49.0, <= 3.4.0"
fixed: "@sveltejs/kit 3.4.1"
class: DoS
relevance: medium
summary: "Memory exhaustion when reading remote functions `form` request bodies (experimental only)"
---

# GHSA-59wf-wmcq-r5j8: Memory exhaustion when reading remote functions `form` request bodies (experimental only)

## What happened
This only affects applications using the experimental remote functions flag and exposing a form remote function. When a remote form request is submitted with the application/x-sveltekit-formdata content type, SvelteKit reads the request body incrementally. Memory used while reading the body grew with the number of chunks the body was split into rather than with its size, so a request within BODY_SIZE_LIMIT could cause the server to hold far more memory than the limit suggests. In addition, when using @sveltejs/adapter-node (or getRequest from @sveltejs/kit/node), a request body that had not finished arriving when the response was sent was not released when the connection closed.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/sveltejs/kit/security/advisories/GHSA-59wf-wmcq-r5j8
- https://github.com/advisories/GHSA-59wf-wmcq-r5j8
