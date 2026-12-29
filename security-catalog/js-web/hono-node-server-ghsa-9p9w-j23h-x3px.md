---
id: GHSA-9p9w-j23h-x3px
project: Hono (@hono/node-server)
category: js-web
published: 2026-12-15
severity: medium
cvss: 5.3 (CVSS v3)
affected: "@hono/node-server >= 2.0.0, < 2.1.13; @hono/node-server >= 1.11.0, < 1.19.20"
fixed: "@hono/node-server 2.1.13; @hono/node-server 1.19.20"
class: other
relevance: low
summary: "Host header check is skipped when the lengths match, letting the Host header rewrite the request path and bypass path-based access control at a reverse proxy"
---

# GHSA-9p9w-j23h-x3px: Host header check is skipped when the lengths match, letting the Host header rewrite the request path and bypass path-based access control at a reverse proxy

## What happened
@hono/node-server builds the request URL from the Host header and the request-target, and rejects a Host header whose parsed hostname differs from it. The check was skipped when the two had the same length. The URL parser expands short IPv4 forms and converts non-ASCII names to Punycode, so a Host header can be padded to that length while carrying a /, \, ? or #. The part after the hostname then becomes the path or query that the application sees.

## Relevance to nauth
This affects development tooling; nauth fronting a production build is not affected, and if a dev server were run as nauth's upstream it would at least be reachable only by signed-in users through nauth (though still open to anything that can reach its loopback port directly).

## References
- https://github.com/honojs/node-server/security/advisories/GHSA-9p9w-j23h-x3px
- https://github.com/advisories/GHSA-9p9w-j23h-x3px
