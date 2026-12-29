---
id: GHSA-23h2-54hc-v3v6
project: Remix
category: js-web
published: 2026-12-16
severity: medium
cvss: 6.5 (CVSS v3)
affected: "@remix-run/node-fetch-server < 1.0.1"
fixed: "@remix-run/node-fetch-server 1.0.1"
class: auth bypass
relevance: medium
summary: "Incorrect request URL handling in @remix-run/node-fetch-server"
---

# GHSA-23h2-54hc-v3v6: Incorrect request URL handling in @remix-run/node-fetch-server

## What happened
@remix-run/node-fetch-server can misinterpret the destination of an incoming HTTP request. Depending on how the application handles routing and authorization, a request may reach the wrong handler or bypass access controls. If you install remix instead of @remix-run/node-fetch-server directly, upgrade to remix@3.3.0 or later, which requires the patched version. On earlier remix 3.x releases, updating your lockfile so that @remix-run/node-fetch-server resolves to 1.0.1 or later also picks up the fix.

## Relevance to nauth
nauth does not strip framework-internal request headers (only hop-by-hop, `Authorization`, `Nauth-Jwt-Assertion`, `traceparent`/`tracestate`, forwarding headers and its own cookies, see src/headers.rs `to_upstream`), so a header-based trigger passes through it unchanged. nauth only authenticates: it gates the whole site (except the `open:` paths of `site.access`) on a valid credential, but any per-route authorization the app enforces in this framework layer is still exposed to every signed-in user.

## References
- https://github.com/remix-run/remix/security/advisories/GHSA-23h2-54hc-v3v6
- https://github.com/advisories/GHSA-23h2-54hc-v3v6
