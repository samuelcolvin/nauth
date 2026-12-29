---
id: GHSA-78xx-29qj-496p
project: Caddy
category: path-matching
published: 2026-12-24
severity: high
cvss: 8.2 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N
affected: github.com/caddyserver/caddy/v2 <= 2.11.4
fixed: "2.11.5"
class: rewrite-then-match non-canonical path
relevance: medium
summary: "Caddy's handle_path and uri strip_prefix could produce a non-canonical path that later path matchers missed but file_server still served."
---

# GHSA-78xx-29qj-496p: Rewrite-then-match non-canonical path in Caddy

## What happened
After the prefix is stripped, the rewritten path is not guaranteed to be absolute and canonical. Path matchers evaluated afterwards may no longer match it. file_server can still resolve the same path to a file under the root, so a path-scoped authorisation directive is silently bypassed.

Path form: handle_path and uri strip_prefix can leave a non-canonical path (trimPathPrefix returns the escaped remainder, installed as URL.Path without making it absolute and canonical); later path matchers miss it while file_server resolves it.

## Relevance to nauth
nauth never rewrites a path. `path::check` accepts the path as it is or answers 400, `site.access` (the `access-rules` branch (pull request 34)) is matched on that same string, and that string is forwarded. There is no prefix to strip, no base path and no rewrite step, so nauth has no second form of the path to check. What is left is the upstream reading the forwarded path differently. The `auth:` matcher allows for letter case, percent-encoding, `;params`, an encoded `?` or `#`, and spaces and dots at the end of a segment, and `known-security-issues.md` lists what it does not allow for.

## References
- https://github.com/caddyserver/caddy/security/advisories/GHSA-78xx-29qj-496p
