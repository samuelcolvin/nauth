---
id: GHSA-63jm-59jj-478j
project: oauth2-proxy
category: identity-proxy
published: 2026-10-01
severity: critical
cvss: 9.1
affected: "> v7.5.0"
fixed: "> v7.15.4"
class: auth bypass
relevance: high
summary: "oauth2-proxy skip-auth path exemptions could be bypassed when downstream components interpreted dot segments, encoded slashes or similar differently."
---

# GHSA-63jm-59jj-478j: Authentication bypass via inconsistent skip-auth path interpretation

## What happened
oauth2-proxy compared skip-auth routes against its own reading of the path, while a downstream proxy or application could resolve the same path differently, for example decoding `%2e%2e` dot segments or encoded slashes. A path that matched a public exemption could then reach a protected resource downstream.

## Relevance to nauth
This is the threat src/path.rs is built for: `check()` refuses `.`/`..` segments, empty segments, backslashes, control bytes and percent-encoded `/`, `.` and `\`, and nauth never rewrites the path, so nauth and the upstream see the same bytes. Remaining things to check against `public_match()` in src/config.rs are encodings `check()` lets through, such as `%3B` (matrix params), `%23` and letter case, if the upstream treats them specially.

## References
- https://github.com/oauth2-proxy/oauth2-proxy/security/advisories/GHSA-63jm-59jj-478j
