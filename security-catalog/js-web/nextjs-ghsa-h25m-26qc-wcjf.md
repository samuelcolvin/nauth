---
id: GHSA-h25m-26qc-wcjf
project: Next.js
category: js-web
published: 2026-01-28
severity: high
cvss: 7.5 (CVSS v3)
affected: next >= 13.0.0, < 15.0.8; next >= 15.1.1-canary.0, < 15.1.12; next >= 15.2.0-canary.0, < 15.2.9; next >= 15.3.0-canary.0, < 15.3.9; next >= 15.4.0-canary.0, < 15.4.11; next >= 15.5.1-canary.0, < 15.5.10; next >= 15.6.0-canary.0, < 15.6.0-canary.61; next >= 16.0.0-beta.0, < 16.0.11; next >= 16.1.0-canary.0, < 16.1.5
fixed: next 15.0.8; next 15.1.12; next 15.2.9; next 15.3.9; next 15.4.11; next 15.5.10; next 15.6.0-canary.61; next 16.0.11; next 16.1.5
class: DoS
relevance: low
summary: "Next.js HTTP request deserialization can lead to DoS when using insecure React Server Components"
---

# GHSA-h25m-26qc-wcjf: Next.js HTTP request deserialization can lead to DoS when using insecure React Server Components

## What happened
A vulnerability affects certain React Server Components packages for versions 19.0.x, 19.1.x, and 19.2.x and frameworks that use the affected packages, including Next.js 13.x, 14.x, 15.x, and 16.x using the App Router. The issue is tracked upstream as CVE-2026-23864. A specially crafted HTTP request can be sent to any App Router Server Function endpoint that, when deserialized, may trigger excessive CPU usage, out-of-memory exceptions, or server crashes. This can result in denial of service in unpatched environments.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/advisories/GHSA-h25m-26qc-wcjf
- https://github.com/facebook/react/security/advisories/GHSA-83fc-fqcc-2hmg
- https://github.com/vercel/next.js/security/advisories/GHSA-h25m-26qc-wcjf
- https://nvd.nist.gov/vuln/detail/CVE-2026-23864
- https://vercel.com/changelog/summary-of-cve-2026-23864
