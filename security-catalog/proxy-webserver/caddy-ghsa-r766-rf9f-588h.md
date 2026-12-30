---
id: GHSA-r766-rf9f-588h
project: Caddy
category: proxy-webserver
published: 2026-11-04
severity: high
cvss: unknown
affected: "<= 2.11.7"
fixed: "2.11.8"
class: path traversal via Host / :authority
relevance: medium
summary: "Host and :authority values with dot segments or slashes escaped a {host}-based document root"
---

# GHSA-r766-rf9f-588h: Host and :authority values with dot segments or slashes escape a {host}-based root

## What happened
A site with `root /srv/sites/{host}` let the client pick the document root: HTTP/1.1 accepted `Host: ..`, and the HTTP/2 and HTTP/3 servers accepted `/` and `\` in `:authority` because Go only applies ValidHostHeader to HTTP/1. The expanded root was cleaned rather than rejected, so `../../etc` moved it anywhere, and file_server or php_fastcgi served or ran files outside the tree. 2.11.8 validates the host before use.

## Relevance to nauth
This shows HTTP/2 `:authority` getting weaker validation than HTTP/1 Host. nauth never builds paths or URLs from the request host: `route()` in src/server.rs refuses any authority not equal to the configured `site.host`, and src/gateway/proxy.rs and the login/OAuth code use `site.host`/`site.origin` from config. Not affected.

## References
- https://github.com/caddyserver/caddy/security/advisories/GHSA-r766-rf9f-588h
- https://github.com/advisories/GHSA-r766-rf9f-588h
