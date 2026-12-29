---
id: GHSA-wwhq-w58m-w29c
project: Caddy
category: proxy-webserver
published: 2026-05-13
severity: high
cvss: unknown
affected: ">= 2.11.0, <= 2.11.2"
fixed: unknown (the advisory lists no patched version)
class: placeholder injection / secret disclosure
relevance: low
summary: "The CVE-2026-30852 fix only covered placeholder keys; literal vars keys still double-expanded header values like {env.SECRET}"
---

# GHSA-wwhq-w58m-w29c: Caddy CVE-2026-30852 fix bypass

## What happened
The fix for CVE-2026-30852 stopped double expansion in vars_regexp only when the variable key was itself a placeholder. With a literal key such as `vars tenant_id {http.request.header.X-Tenant-ID}`, a header value of `{env.AWS_SECRET_ACCESS_KEY}` or `{file./etc/passwd}` was expanded on the second pass and could be reflected back, leaking secrets.

## Relevance to nauth
nauth has no runtime placeholder expansion of request data; header values are copied, never interpreted. Low.

## References
- https://github.com/caddyserver/caddy/security/advisories/GHSA-wwhq-w58m-w29c
- https://github.com/advisories/GHSA-wwhq-w58m-w29c
