---
id: GHSA-jf74-f69g-hcj9
project: Caddy
category: proxy-webserver
published: 2026-11-04
severity: medium
cvss: unknown
affected: "<= 2.11.7"
fixed: "2.11.8"
class: information disclosure (private keys served)
relevance: low
summary: "With no HOME or XDG_DATA_HOME, Caddy stored keys under ./caddy and a file_server rooted at . served them"
---

# GHSA-jf74-f69g-hcj9: file_server exposes private keys when the data directory falls back to ./caddy

## What happened
When neither XDG_DATA_HOME nor HOME is set (some containers, systemd units, CI), Caddy's AppDataDir() falls back to the relative path ./caddy, so certificates, private keys and local CA keys sit under the working directory. `caddy file-server` and any file_server rooted at `.` then served those files to anyone. 2.11.8 hides the absolute data directory from file_server when it is relative.

## Relevance to nauth
nauth serves no files from disk (only the embedded stylesheet and a favicon fetched at start, via `/auth/static/{name}` in src/endpoints.rs), and a relative `file://` store URL is resolved against the config file directory in src/config.rs, not served. Low.

## References
- https://github.com/caddyserver/caddy/security/advisories/GHSA-jf74-f69g-hcj9
- https://github.com/advisories/GHSA-jf74-f69g-hcj9
