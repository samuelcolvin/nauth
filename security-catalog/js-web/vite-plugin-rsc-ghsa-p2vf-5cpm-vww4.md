---
id: GHSA-p2vf-5cpm-vww4
project: Vite RSC plugin (@vitejs/plugin-rsc)
category: js-web
published: 2026-11-30
severity: high
cvss: 8.7 (CVSS v4)
affected: "@vitejs/plugin-rsc <= 0.5.39"
fixed: "@vitejs/plugin-rsc 0.5.40"
class: DoS
relevance: low
summary: "Server function requests can exhaust memory through an unbounded cache of server reference ids"
---

# GHSA-p2vf-5cpm-vww4: Server function requests can exhaust memory through an unbounded cache of server reference ids

## What happened
@vitejs/plugin-rsc caches server reference loads in one global map for the life of the process, and the keys are ids chosen by the client. An unauthenticated client can add a new entry with every distinct id it sends, so the server's memory grows until the process runs out of memory.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/vitejs/vite-plugin-react/security/advisories/GHSA-p2vf-5cpm-vww4
- https://github.com/advisories/GHSA-p2vf-5cpm-vww4
