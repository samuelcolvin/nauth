---
id: GHSA-m6v8-q55p-j4jm
project: FrankenPHP (Windows)
category: path-matching
published: 2026-12-17
severity: medium
cvss: 6.5 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:H/A:N
affected: github.com/dunglas/frankenphp >= 1.12.0, <= 1.14.1
fixed: "1.14.2"
class: encoded trailing dots and spaces
relevance: medium
summary: "On Windows, FrankenPHP kept components of encoded dots or spaces that Caddy's escaped-path matchers dropped, bypassing path rules."
---

# GHSA-m6v8-q55p-j4jm: Encoded trailing dots and spaces in FrankenPHP (Windows)

## What happened
When a path pattern containing % decides which scripts may run, Caddy on Windows treats a component of only encoded spaces or dots as empty. FrankenPHP keeps the component when it resolves the script. A client can run an existing PHP script that the rule should deny.

Path form: A path component made only of %20 or %2e is empty for Caddy's % path matchers on Windows but kept by FrankenPHP.

## Relevance to nauth
nauth models two Windows readings in `auth:` entries of `site.access` (the `access-rules` branch (pull request 34)): letter case, and dots and spaces at the end of a segment. It does not model 8.3 short names, alternate data streams, or `<`, `>` and `"` as wildcards. Checked: `/account::$DATA/x` and `/account~1/x` are open under `auth:/account/*` followed by `open:/*`. A backslash, raw or encoded, gets a 400. With IIS or a Windows file server behind nauth, list what is open and leave the rest to the default.

## References
- https://github.com/php/frankenphp/security/advisories/GHSA-m6v8-q55p-j4jm
