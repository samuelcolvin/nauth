---
id: GHSA-cp28-5662-543f
project: traefik
category: proxy-webserver
published: 2026-11-12
severity: high
cvss: 7.8
affected: v2 <= v2.11.61; v3 >= v3.0.0, <= v3.7.17; v3 >= v3.8.0-rc.1, <= v3.8.0-rc.1
fixed: v2.11.62, v3.7.18, v3.8.0-rc.2
class: path normalisation auth bypass
relevance: high
summary: "sanitizePath leaves dot-segments with path parameters (/..;x/) unresolved, so Servlet/Spring backends resolve a different path than Traefik routed"
---

# GHSA-cp28-5662-543f: sanitizePath does not remove path-parameter dot-segments (/..;x/), enabling path-based authorization bypass

## What happened
Traefik's sanitizePath option (on by default) resolves . and .. segments and duplicate slashes before routing, but left a dot-segment carrying a path parameter, such as /..;x/, alone. Routing and middlewares saw the unresolved path, which was forwarded unchanged. A backend that strips path parameters (Servlet containers, Spring) resolves /public/..;x/admin to /admin, so where one backend sat behind both a public router and an auth-protected router, one unauthenticated request reached the protected resource. Patched versions resolve dot and empty segments carrying parameters.

## Relevance to nauth
Directly relevant. check() in src/path.rs rejects segments equal to "." or "..", but a segment like "..;x" (or ".;x", or ";x" as an empty segment) passes and is forwarded as is. With site.public_paths (config::public_match in src/config.rs), a request for /public/..;x/admin matches the /public/ prefix and goes to the upstream without authentication; a Servlet/Spring/Tomcat upstream would serve /admin. Consider refusing any segment whose part before ';' is empty, "." or ".." (and %3b-encoded variants), with tests.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-cp28-5662-543f
- https://github.com/advisories/GHSA-cp28-5662-543f
- https://github.com/traefik/traefik/releases/tag/v2.11.62
- https://github.com/traefik/traefik/releases/tag/v3.7.18
- https://github.com/traefik/traefik/releases/tag/v3.8.0-rc.2
