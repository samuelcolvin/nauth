---
id: GHSA-8mcj-74f6-xg72
project: Skipper
category: path-matching
published: 2026-12-07
severity: high
cvss: 7.5 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:L/A:N
affected: github.com/zalando/skipper <= 0.29.3
fixed: v0.29.4
class: path-parameter dot segment not cleaned
relevance: high
summary: "Skipper's route matching did not treat ..;x as a dot segment, so such paths matched one route and reached a backend that resolves them."
---

# GHSA-8mcj-74f6-xg72: Path-parameter dot segment not cleaned in Skipper

## What happened
Route matching cleans the path with httppath.Clean, which collapses only an exact .. segment. The request matches the permissive PathSubtree("/app/public") route and not the /app/admin route that carries an auth filter. The proxy forwards the path unchanged, and servlet upstreams such as Tomcat and Jetty strip the ;x parameter and resolve the dot segment.

Path form: GET /app/public/..;x/admin/index.html: httppath.Clean leaves ..;x as an ordinary segment, so the route for /app/public matches and the path is forwarded verbatim.

## Relevance to nauth
`site.access` on the `access-rules` branch (pull request 34) has to get this right. An `auth:` entry drops `;params` from each segment before it compares, so `auth:/account/*` covers `/account;a=1/x` and `/;x/account/x`. `path::check` answers 400 for a dot segment followed by `;`, plain or as `%3B` (`/public/..;/admin`, `/a/.;x/b`). An `open:` entry matches only the path as written, so `/public;x/admin` is not open under `open:/public/*`. Checking this class found one bypass on the branch, fixed in commit dcd716f: `/a;%3F/b/x` was open under `auth:/a/b/*` followed by `open:/*`. The matcher ended the path at the encoded `?` before it dropped the `;params`, and Tomcat, Jetty and Spring drop them first. `tests/properties.rs` and the fuzz target now have an `auth:` entry two segments below an `open:` one, which the earlier entries could not show.

## References
- https://github.com/zalando/skipper/security/advisories/GHSA-8mcj-74f6-xg72
