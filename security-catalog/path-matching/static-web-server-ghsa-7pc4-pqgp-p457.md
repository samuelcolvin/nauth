---
id: GHSA-7pc4-pqgp-p457
project: static-web-server
category: path-matching
published: 2026-12-16
severity: medium
cvss: 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
affected: static-web-server >= 2.43.0, <= 2.44.3; static-web-server >= 3.0.0-beta.1, <= 3.0.0-beta.4
fixed: 2.44.4; 3.0.0-beta.5
class: rule matching skipped for long paths
relevance: low
summary: "static-web-server skipped redirect and rewrite rules for paths over 8 KiB, so padding a path with ./ bypassed a rule."
---

# GHSA-7pc4-pqgp-p457: Rule matching skipped for long paths in static-web-server

## What happened
To bound regex work, redirects and rewrites are not matched when the request path exceeds 8192 bytes. The request is then handled as a normal file request. Padding with ./ segments reaches the same file, so a rule that blocks a path is bypassed.

Path form: A request path longer than 8192 bytes, for example padded with ./ segments, skips all redirect and rewrite matching and is served as a plain file request.

## Relevance to nauth
This is specific to that project's own rule engine, cache or configuration, and nauth has no counterpart. On the `access-rules` branch (pull request 34) a path is checked once (`path::check`), matched once against the entries of `site.access` in order, and forwarded as it arrived, for every request on a connection: a second request on a kept-alive connection for an `auth:` path gets a 401.

## References
- https://github.com/static-web-server/static-web-server/security/advisories/GHSA-7pc4-pqgp-p457
