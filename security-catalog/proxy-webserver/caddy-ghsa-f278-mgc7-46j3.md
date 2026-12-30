---
id: GHSA-f278-mgc7-46j3
project: Caddy
category: proxy-webserver
published: 2026-11-04
severity: medium
cvss: 5.9
affected: ">= 2.4.6, <= 2.11.7"
fixed: "2.11.8"
class: path normalization auth bypass
relevance: high
summary: "Caddy matchers saw the cleaned path while php_fastcgi derived SCRIPT_FILENAME from the raw path, so /admin.php/../x.php ran a protected script"
---

# GHSA-f278-mgc7-46j3: php_fastcgi authorization bypass via dot-segments in the request path

## What happened
Route matchers evaluated the path.Clean()ed path while the FastCGI transport built SCRIPT_FILENAME from the raw path. A request like `/admin.php/../../nope.php` (or with `%2f`) was judged as `/nope.php` by basic_auth or handle rules, while php-fpm was told to run `/srv/admin.php`, so an unauthenticated client could execute a protected script.

## Relevance to nauth
This is the exact proxy-vs-upstream path disagreement nauth is built to prevent. src/path.rs refuses dot segments, encoded dots/slashes/backslashes, empty segments and control bytes with a 400, and the same unmodified string is matched by `Access::is_open()` (src/config.rs) and credential scoping in src/gateway/auth.rs and forwarded upstream. Not affected; keep the `refused` tests in src/path.rs covering `/a/../b` and `%2e%2e`.

## References
- https://github.com/caddyserver/caddy/security/advisories/GHSA-f278-mgc7-46j3
- https://github.com/advisories/GHSA-f278-mgc7-46j3
