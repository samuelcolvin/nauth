---
id: GHSA-q4gf-8mx6-v5v3
project: Next.js
category: js-web
published: 2026-04-10
severity: high
cvss: 7.5 (CVSS v3)
affected: next >= 13.0.0, < 15.5.15; next >= 16.0.0-beta.0, < 16.2.3
fixed: next 15.5.15; next 16.2.3
class: DoS
relevance: low
summary: "Next.js has a Denial of Service with Server Components"
---

# GHSA-q4gf-8mx6-v5v3: Next.js has a Denial of Service with Server Components

## What happened
A vulnerability affects certain React Server Components packages for versions 19.x and frameworks that use the affected packages, including Next.js 13.x, 14.x, 15.x, and 16.x using the App Router. The issue is tracked upstream as CVE-2026-23869. You can read more about this advisory our this changelog. A specially crafted HTTP request can be sent to any App Router Server Function endpoint that, when deserialized, may trigger excessive CPU usage.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/advisories/GHSA-q4gf-8mx6-v5v3
- https://github.com/vercel/next.js/security/advisories/GHSA-q4gf-8mx6-v5v3
- https://vercel.com/changelog/summary-of-cve-2026-23869
