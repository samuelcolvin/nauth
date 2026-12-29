---
id: GHSA-jq3r-fm75-36v3
project: Caddy (Windows)
category: path-matching
published: 2026-12-24
severity: medium
cvss: unknown
affected: github.com/caddyserver/caddy/v2 <= 2.11.4
fixed: "2.11.5"
class: NTFS 8.3 short name path rule bypass
relevance: medium
summary: "On Windows, Caddy's 8.3 short-name check only covered the last path component, so a short directory name bypassed path-based authorization."
---

# GHSA-jq3r-fm75-36v3: NTFS 8.3 short name path rule bypass in Caddy (Windows)

## What happened
Caddy rejects Windows short names only when the final path component is 12 characters or shorter. A protected directory requested by its 8.3 short name, followed by a longer file name, is not rejected. The request misses the protected route and file_server serves the file.

Path form: An NTFS 8.3 short name in a parent directory component, with a final file name longer than 12 characters, skips the short-name rejection check, which only looks at the final component.

## Relevance to nauth
nauth models two Windows readings in `auth:` entries of `site.access` (the `access-rules` branch (pull request 34)): letter case, and dots and spaces at the end of a segment. It does not model 8.3 short names, alternate data streams, or `<`, `>` and `"` as wildcards. Checked: `/account::$DATA/x` and `/account~1/x` are open under `auth:/account/*` followed by `open:/*`. A backslash, raw or encoded, gets a 400. With IIS or a Windows file server behind nauth, list what is open and leave the rest to the default.

## References
- https://github.com/caddyserver/caddy/security/advisories/GHSA-jq3r-fm75-36v3
