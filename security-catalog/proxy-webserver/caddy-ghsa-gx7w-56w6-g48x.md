---
id: GHSA-gx7w-56w6-g48x
project: Caddy
category: proxy-webserver
published: 2026-05-13
severity: medium
cvss: 4.3
affected: "< 2.11.3"
fixed: "2.11.3"
class: authorization bypass (prefix matching)
relevance: medium
summary: "Caddy remote admin access checked paths with HasPrefix, so access to /pki/ca/prod also granted /pki/ca/prod-backup"
---

# GHSA-gx7w-56w6-g48x: Remote admin authorization bypass on PKI endpoints via prefix-based path matching

## What happened
admin.go authorized remote admin requests with `strings.HasPrefix(r.URL.Path, allowedPath)`, with no segment boundary, so a certificate scoped to `/pki/ca/prod` could reach sibling resources such as `/pki/ca/prod-backup`.

## Relevance to nauth
Same check as for CVE-2026-45692: nauth's prefix scoping in src/gateway/auth.rs and `Access::is_open()` in src/config.rs only match at a `/` boundary (or a configured prefix ending in `/`), and `Paths::is_reserved()` in src/config.rs does the same for nauth's own paths. Not affected; the tests `reserved()` in src/path.rs (`/.well-known/jwks.jsonx`) already cover the sibling case.

## References
- https://github.com/caddyserver/caddy/security/advisories/GHSA-gx7w-56w6-g48x
- https://github.com/advisories/GHSA-gx7w-56w6-g48x
