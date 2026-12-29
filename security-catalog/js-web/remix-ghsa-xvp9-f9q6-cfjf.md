---
id: GHSA-xvp9-f9q6-cfjf
project: Remix
category: js-web
published: 2026-12-16
severity: medium
cvss: 5.3 (CVSS v3)
affected: "@remix-run/node-fetch-server < 1.1.0"
fixed: "@remix-run/node-fetch-server 1.1.0"
class: information disclosure
relevance: medium
summary: "Request path normalization can bypass access controls in @remix-run/node-fetch-server"
---

# GHSA-xvp9-f9q6-cfjf: Request path normalization can bypass access controls in @remix-run/node-fetch-server

## What happened
@remix-run/node-fetch-server can interpret a request path differently from an upstream proxy or firewall. Applications that rely on those systems for path-based access control may expose protected routes and data. If you install remix instead of @remix-run/node-fetch-server directly, upgrade to remix@3.4.0 or later, which requires the patched version. On earlier remix 3.x releases, updating your lockfile so that @remix-run/node-fetch-server resolves to 1.1.0 or later also picks up the fix.

## Relevance to nauth
This bug is inside the application framework or library; nauth in front neither introduces nor fixes it, apart from limiting non-public routes to signed-in users.

## References
- https://github.com/remix-run/remix/security/advisories/GHSA-xvp9-f9q6-cfjf
- https://github.com/advisories/GHSA-xvp9-f9q6-cfjf
