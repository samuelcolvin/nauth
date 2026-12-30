---
id: GHSA-69hv-5jfc-mvmv
project: Caddy
category: proxy-webserver
published: 2026-11-04
severity: medium
cvss: unknown
affected: "<= 2.11.7"
fixed: "2.11.8"
class: double decoding / path deny-rule bypass
relevance: medium
summary: "rewrite inserted {http.matchers.file.remainder} unescaped and decoded it again, turning ..%252f into ../ past deny rules"
---

# GHSA-69hv-5jfc-mvmv: rewrite re-decodes {http.matchers.file.remainder}, bypassing path-based deny rules

## What happened
The rewrite handler inserted the decoded `{http.matchers.file.remainder}` placeholder raw and then percent-decoded the rewritten URI a second time, after the matchers had already run on the original path. A double-encoded path info such as `..%252f` became `../` and reached files a deny rule protected, and `%3F`/`%23` could replace the query or truncate the path. The fix escapes the remainder like the other path placeholders.

## Relevance to nauth
nauth decodes nothing in the path and forwards exactly the string it checked (src/path.rs module comment; `Outgoing.path_and_query` in src/gateway/proxy.rs). The only decoding is of the query in `split_auth_param()` (src/headers.rs), which keeps the other pairs byte for byte. Not affected.

## References
- https://github.com/caddyserver/caddy/security/advisories/GHSA-69hv-5jfc-mvmv
- https://github.com/advisories/GHSA-69hv-5jfc-mvmv
