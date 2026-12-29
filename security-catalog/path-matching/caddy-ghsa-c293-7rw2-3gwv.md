---
id: GHSA-c293-7rw2-3gwv
project: Caddy (Windows)
category: path-matching
published: 2026-12-24
severity: high
cvss: 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
affected: github.com/caddyserver/caddy/v2 <= 2.11.4
fixed: "2.11.5"
class: backslash not normalized in path_regexp matcher
relevance: medium
summary: "On Windows, Caddy's path_regexp matcher did not normalize backslashes, so /private\\secret.txt bypassed a ^/private/ guard."
---

# GHSA-c293-7rw2-3gwv: Backslash not normalised in path_regexp matcher in Caddy (Windows)

## What happened
The fix for CVE-2026-52844 added Windows backslash normalization to the path matcher only. The regex matcher still sees the backslash as an ordinary character. A route guard written with path_regexp does not match, and file_server serves the protected file.

Path form: GET /private\secret.txt is not matched by a path_regexp ^/private/ guard, because backslash normalization was added to MatchPath but not to MatchPathRE.

## Relevance to nauth
nauth answers 400 for a path with an encoded slash or backslash, encoded once or twice (`%2f`, `%5c`, `%252f`), and for a raw backslash (`path::check`). A segment boundary is therefore the same for nauth and for an upstream that decodes once or twice, and `site.access` on the `access-rules` branch (pull request 34) never sees such a path. Checked: `/account%2fx`, `/account%5cx`, `/public%2f..%2fadmin` and `/account\x` are refused. An application that needs `%2F` inside a segment cannot be put behind nauth. Open: three levels of encoding (`%25252f`) pass the check and are forwarded as sent.

## References
- https://github.com/caddyserver/caddy/security/advisories/GHSA-c293-7rw2-3gwv
