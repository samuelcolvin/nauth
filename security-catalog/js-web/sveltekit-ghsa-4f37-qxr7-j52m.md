---
id: GHSA-4f37-qxr7-j52m
project: SvelteKit
category: js-web
published: 2026-11-25
severity: medium
cvss: 4.8 (CVSS v3)
affected: "@sveltejs/kit <= 3.4.0"
fixed: "@sveltejs/kit 3.4.1"
class: cache poisoning / cache confusion
relevance: medium
summary: "Missing `Vary: Accept` on some responses from routes with both a page and an endpoint enables shared cache poisoning"
---

# GHSA-4f37-qxr7-j52m: Missing `Vary: Accept` on some responses from routes with both a page and an endpoint enables shared cache poisoning

## What happened
When a route has both a +page and a +server file, SvelteKit serves either the page or the endpoint for GET and HEAD requests depending on the Accept request header, and adds Vary: Accept so that caches store the two responses separately. In some cases this header was missing: when the request handler threw an error, the resulting error response (which is also negotiated on Accept) did not include Vary: Accept when the application set its own vary header via setHeaders, it replaced Accept instead of being combined with it

## Relevance to nauth
nauth does not cache responses, but a shared cache or CDN placed in front of nauth could store authenticated responses if the app marks them cacheable, so the app's `Cache-Control`/`Vary` behaviour still matters. nauth does not strip framework-internal request headers (only hop-by-hop, `Authorization`, `Nauth-Jwt-Assertion`, `traceparent`/`tracestate`, forwarding headers and its own cookies, see src/headers.rs `to_upstream`), so a header-based trigger passes through it unchanged.

## References
- https://github.com/sveltejs/kit/security/advisories/GHSA-4f37-qxr7-j52m
- https://github.com/advisories/GHSA-4f37-qxr7-j52m
