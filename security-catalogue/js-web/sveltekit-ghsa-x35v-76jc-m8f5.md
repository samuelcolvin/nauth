---
id: GHSA-x35v-76jc-m8f5
project: SvelteKit
category: js-web
published: 2026-11-25
severity: medium
cvss: 5.9 (CVSS v3)
affected: "@sveltejs/kit <= 3.4.0"
fixed: "@sveltejs/kit 3.4.1"
class: DoS
relevance: low
summary: "ReDoS in SvelteKit route matching for routes with multiple params"
---

# GHSA-x35v-76jc-m8f5: ReDoS in SvelteKit route matching for routes with multiple params

## What happened
SvelteKit is vulnerable to remote CPU-exhaustion DoS attacks via specifically-crafted request paths. Applications are affected if they have a route where several dynamic parameters could match the same part of the path, most commonly multiple parameters separated by static text inside a single path segment, such as src/routes/api/[lang]-[region]-[slug].json. The cost grows quickly with the number of such parameters, and with three or more of them a single request within common URL length limits can block the server's event loop for multiple seconds, delaying all other requests handled by that process.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/sveltejs/kit/security/advisories/GHSA-x35v-76jc-m8f5
- https://github.com/advisories/GHSA-x35v-76jc-m8f5
