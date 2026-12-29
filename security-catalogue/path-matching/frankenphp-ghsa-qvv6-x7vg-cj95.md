---
id: GHSA-qvv6-x7vg-cj95
project: FrankenPHP
category: path-matching
published: 2026-12-24
severity: medium
cvss: 5.9 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N
affected: github.com/dunglas/frankenphp >= 1.0.0-beta.2, <= 1.14.2
fixed: unknown
class: trailing dot on FAT filesystem
relevance: medium
summary: "FrankenPHP served PHP source for a path with a trailing dot when the document root was on a FAT filesystem."
---

# GHSA-qvv6-x7vg-cj95: Trailing dot on FAT filesystem in FrankenPHP

## What happened
The generated PHP route matches requests by URL text, and the file route behind it excludes only the same patterns. A path with a trailing dot matches neither and goes to the file server. On a vfat or msdos document root the kernel opens the PHP file and its source is sent. There is no code change; the documentation now warns and gives a Caddyfile rule that rejects such paths.

Path form: GET /config.php. (also /config.php.. or /CONFIG.PHP.) matches neither the .php nor the .php/ route patterns and reaches the file server; the Linux FAT drivers ignore trailing dots, so config.php is opened.

## Relevance to nauth
nauth models two Windows readings in `auth:` entries of `site.access` (the `access-rules` branch (pull request 34)): letter case, and dots and spaces at the end of a segment. It does not model 8.3 short names, alternate data streams, or `<`, `>` and `"` as wildcards. Checked: `/account::$DATA/x` and `/account~1/x` are open under `auth:/account/*` followed by `open:/*`. A backslash, raw or encoded, gets a 400. With IIS or a Windows file server behind nauth, list what is open and leave the rest to the default.

## References
- https://github.com/php/frankenphp/security/advisories/GHSA-qvv6-x7vg-cj95
