---
id: GHSA-prjg-x2qj-wj3g
project: SvelteKit
category: js-web
published: 2026-10-05
severity: medium
cvss: 5.3 (CVSS v3)
affected: "@sveltejs/kit <= 2.70.3"
fixed: "@sveltejs/kit >= 2.70.4"
class: SSRF
relevance: low
summary: "SSRF via redirects in server-side self-fetch fallbacks"
---

# GHSA-prjg-x2qj-wj3g: SSRF via redirects in server-side self-fetch fallbacks

## What happened
In certain circumstances, SvelteKit makes server-side fallback requests to URLs derived from the incoming request origin. These self-fetches occur when retrieving prerendered data for experimental prerender remote functions, serving rerouted prerendered content, fetching static or prerendered resources without an internal read implementation, and handling same-origin subrequests that cannot be resolved from the server manifest (including during error-page rendering). If an attacker can influence the request origin and trigger one of these fallback paths, SvelteKit can make a request to an attacker-controlled server.

## Relevance to nauth
This affects development tooling; nauth fronting a production build is not affected, and if a dev server were run as nauth's upstream it would at least be reachable only by signed-in users through nauth (though still open to anything that can reach its loopback port directly).

## References
- https://github.com/sveltejs/kit/security/advisories/GHSA-prjg-x2qj-wj3g
- https://github.com/advisories/GHSA-prjg-x2qj-wj3g
