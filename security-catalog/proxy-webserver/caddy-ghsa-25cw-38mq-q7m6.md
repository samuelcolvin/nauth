---
id: GHSA-25cw-38mq-q7m6
project: Caddy
category: proxy-webserver
published: 2026-11-04
severity: medium
cvss: unknown
affected: "<= 2.11.7"
fixed: "2.11.8"
class: path normalization / access rule bypass
relevance: medium
summary: "try_files resolved /file/./ to the regular file while path matchers saw a directory path, bypassing suffix deny rules"
---

# GHSA-25cw-38mq-q7m6: file matcher resolves /file/./ to a regular file, bypassing suffix path rules

## What happened
The file matcher ran path.Clean on try_files candidates, which dropped the trailing slash, so `/.env/./` was rewritten to the file `/.env` while earlier path matchers saw `/.env/` and a rule like `path *.env` did not match. file_server also skipped its canonical redirect and served the file. php_fastcgi and FrankenPHP's php_server were affected via their built-in try_files route.

## Relevance to nauth
Same class as nauth's design concern (the proxy and the upstream disagreeing on a path), but nauth avoids it by refusing rather than cleaning: `check()` in src/path.rs returns 400 for `.`/`..` segments, empty segments and encoded `.`, `/` or `\`, and nauth never rewrites the path it forwards. Not affected.

## References
- https://github.com/caddyserver/caddy/security/advisories/GHSA-25cw-38mq-q7m6
- https://github.com/advisories/GHSA-25cw-38mq-q7m6
