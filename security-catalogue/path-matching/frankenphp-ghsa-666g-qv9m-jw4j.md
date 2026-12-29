---
id: GHSA-666g-qv9m-jw4j
project: FrankenPHP (Windows)
category: path-matching
published: 2026-12-17
severity: medium
cvss: 6.5 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:H/A:N
affected: github.com/dunglas/frankenphp >= 1.12.0, <= 1.14.1
fixed: "1.14.2"
class: DOS wildcard characters in script path
relevance: medium
summary: "On Windows, DOS wildcard characters in the script path resolved to a protected script while missing the Caddy path rule."
---

# GHSA-666g-qv9m-jw4j: DOS wildcard characters in script path in FrankenPHP (Windows)

## What happened
Replacing one character of a path with <, > or " yields a path that Caddy's rules do not match. Windows expands the character as a wildcard when the script file is opened. The same characters can select an uploaded file through its 8.3 short name, which gets around the short-name check added in 1.13.5.

Path form: /admi%3E/tool.php runs admin\tool.php: the characters <, > and " act as DOS wildcards in the Windows file lookup but do not match the Caddy rule for /admin/.

## Relevance to nauth
nauth models two Windows readings in `auth:` entries of `site.access` (the `access-rules` branch (pull request 34)): letter case, and dots and spaces at the end of a segment. It does not model 8.3 short names, alternate data streams, or `<`, `>` and `"` as wildcards. Checked: `/account::$DATA/x` and `/account~1/x` are open under `auth:/account/*` followed by `open:/*`. A backslash, raw or encoded, gets a 400. With IIS or a Windows file server behind nauth, list what is open and leave the rest to the default.

## References
- https://github.com/php/frankenphp/security/advisories/GHSA-666g-qv9m-jw4j
