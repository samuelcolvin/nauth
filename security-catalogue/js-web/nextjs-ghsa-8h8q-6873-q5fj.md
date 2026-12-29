---
id: GHSA-8h8q-6873-q5fj
project: Next.js
category: js-web
published: 2026-05-11
severity: high
cvss: 7.5 (CVSS v3)
affected: next >= 13.0.0, < 15.5.16; next >= 16.0.0, < 16.2.5
fixed: next 15.5.16; next 16.2.5
class: DoS
relevance: low
summary: "Next.js Vulnerable to Denial of Service with Server Components"
---

# GHSA-8h8q-6873-q5fj: Next.js Vulnerable to Denial of Service with Server Components

## What happened
A vulnerability affects certain React Server Components packages for versions 19.x and frameworks that use the affected packages, including Next.js 13.x, 14.x, 15.x, and 16.x using the App Router. The issue is tracked upstream as CVE-2026-23870. A specially crafted HTTP request can be sent to any App Router Server Function endpoint that, when deserialized, may trigger excessive CPU usage. This can result in denial of service in unpatched environments.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/advisories/GHSA-8h8q-6873-q5fj
- https://github.com/facebook/react/security/advisories/GHSA-rv78-f8rc-xrxh
- https://github.com/vercel/next.js/security/advisories/GHSA-8h8q-6873-q5fj
- https://github.com/vitejs/vite-plugin-react/security/advisories/GHSA-w94c-4vhp-22gx
- https://nvd.nist.gov/vuln/detail/CVE-2026-23870
