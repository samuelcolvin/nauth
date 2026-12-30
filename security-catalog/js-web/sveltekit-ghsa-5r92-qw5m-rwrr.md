---
id: GHSA-5r92-qw5m-rwrr
project: SvelteKit
category: js-web
published: 2026-11-25
severity: medium
cvss: unknown
affected: "@sveltejs/kit >= 2.42.0, <= 3.4.0"
fixed: "@sveltejs/kit 3.4.1"
class: DoS
relevance: medium
summary: "Unbounded array lengths in data parsed from a remote functions `form` enable DoS"
---

# GHSA-5r92-qw5m-rwrr: Unbounded array lengths in data parsed from a remote functions `form` enable DoS

## What happened
This only affects applications using the experimental remote functions flag and the form remote function. A specially-crafted form submission could produce parsed form data containing arrays with an extremely large length, regardless of the size of the request. Code that iterates over these arrays, such as schema validation or serialization, could then block the event loop for extended periods of time or exhaust the server's memory and crash the process. This happens before the form's handler runs, so no authentication is required.

## Relevance to nauth
With `upstream.websockets` on, nauth proxies WebSocket upgrades by splicing the two upgraded connections (src/gateway/proxy.rs `splice`), so the same handling questions (Origin, failed or rejected upgrades, half-open sockets) apply to its own upgrade path. Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/sveltejs/kit/security/advisories/GHSA-5r92-qw5m-rwrr
- https://github.com/advisories/GHSA-5r92-qw5m-rwrr
