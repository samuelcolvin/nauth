---
id: GHSA-xvw4-g78j-mxv7
project: Skipper
category: path-matching
published: 2026-12-07
severity: medium
cvss: 6.5 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:H
affected: github.com/zalando/skipper >= 0.26.7, <= v0.29.3
fixed: v0.29.4
class: cache key from decoded path
relevance: medium
summary: "Skipper's cache() filter keyed on the decoded path, so the backend's answer for /a%2Fb was served to users of /a/b."
---

# GHSA-xvw4-g78j-mxv7: Cache key from decoded path in Skipper

## What happened
The cache key is a hash of the decoded path. The backend receives the escaped path and treats /a%2Fb and /a/b as two URLs. An unauthenticated client stores the response for /a%2Fb, often a 404, under the key of /a/b, and later users get it until the entry expires.

Path form: /a%2Fb and /a/b get the same cache key because cacheKey() hashes the decoded r.URL.Path while the proxy forwards the escaped path to the backend.

## Relevance to nauth
nauth answers 400 for a path with an encoded slash or backslash, encoded once or twice (`%2f`, `%5c`, `%252f`), and for a raw backslash (`path::check`). A segment boundary is therefore the same for nauth and for an upstream that decodes once or twice, and `site.access` on the `access-rules` branch (pull request 34) never sees such a path. Checked: `/account%2fx`, `/account%5cx`, `/public%2f..%2fadmin` and `/account\x` are refused. An application that needs `%2F` inside a segment cannot be put behind nauth. Open: three levels of encoding (`%25252f`) pass the check and are forwarded as sent.

## References
- https://github.com/zalando/skipper/security/advisories/GHSA-xvw4-g78j-mxv7
