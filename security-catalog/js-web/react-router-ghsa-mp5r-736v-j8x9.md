---
id: GHSA-mp5r-736v-j8x9
project: React Router / Remix
category: js-web
published: 2026-11-18
severity: high
cvss: 7.5 (CVSS v3)
affected: "@react-router/node >= 8.0.0, < 8.3.1; @react-router/serve >= 8.0.0, < 8.3.1; @react-router/dev >= 8.0.0, < 8.3.1; @react-router/node >=7.0.0, <7.18.6; @react-router/serve >=7.9.2, <7.18.6"
fixed: "@react-router/node 8.3.1; @react-router/serve 8.3.1; @react-router/dev 8.3.1; @react-router/node 7.18.6; @react-router/serve 7.18.6"
class: DoS
relevance: low
summary: "Denial of service in Node.js request handling"
---

# GHSA-mp5r-736v-j8x9: Denial of service in Node.js request handling

## What happened
A vulnerable request-handling dependency used by @react-router/node, @react-router/serve, and @react-router/dev may allow specially crafted requests to terminate the server process, resulting in denial of service. Affected Modes: Framework, RSC Data (unstable), and RSC Framework (unstable), depending on the Node.js server integration. Exploitation requires requests to reach an affected Node.js request listener.

## Relevance to nauth
Exposure is reduced behind nauth: unauthenticated clients can only reach the app on the `open:` paths of `site.access`, and nauth caps header size and concurrent requests (src/server.rs), but signed-in users, and anyone on an open path, can still trigger it.

## References
- https://github.com/remix-run/react-router/security/advisories/GHSA-mp5r-736v-j8x9
- https://github.com/advisories/GHSA-mp5r-736v-j8x9
