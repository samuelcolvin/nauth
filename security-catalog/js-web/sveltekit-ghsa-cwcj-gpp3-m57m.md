---
id: GHSA-cwcj-gpp3-m57m
project: SvelteKit
category: js-web
published: 2026-11-25
severity: low
cvss: unknown
affected: "@sveltejs/kit >= 3.0.0-next.25, <= 3.4.0"
fixed: "@sveltejs/kit 3.4.1"
class: DoS
relevance: low
summary: "Responses with immutable headers crash adapter-node when `reroute` changes the pathname in apps without server routes"
---

# GHSA-cwcj-gpp3-m57m: Responses with immutable headers crash adapter-node when `reroute` changes the pathname in apps without server routes

## What happened
In affected versions, @sveltejs/kit can attempt to add a header to a response with immutable headers (such as one returned from fetch or Response.redirect) outside of its error handling. With @sveltejs/adapter-node, the resulting uncaught exception crashes the server, denying service to any other requests routed to it.

## Relevance to nauth
This affects development tooling; nauth fronting a production build is not affected, and if a dev server were run as nauth's upstream it would at least be reachable only by signed-in users through nauth (though still open to anything that can reach its loopback port directly).

## References
- https://github.com/sveltejs/kit/security/advisories/GHSA-cwcj-gpp3-m57m
- https://github.com/advisories/GHSA-cwcj-gpp3-m57m
