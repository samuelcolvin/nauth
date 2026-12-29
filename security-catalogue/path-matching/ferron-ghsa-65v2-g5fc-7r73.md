---
id: GHSA-65v2-g5fc-7r73
project: Ferron
category: path-matching
published: 2026-09-25
severity: high
cvss: 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
affected: Ferron >= 3.0.0-beta.1, <= 3.0.0-rc.5
fixed: 3.0.0-rc.6
class: encoded slash bypasses location block
relevance: medium
summary: "Ferron kept %2F encoded for routing but decoded it for file lookup, so /private%2Fsecret bypassed a location block."
---

# GHSA-65v2-g5fc-7r73: Encoded slash bypasses location block in Ferron

## What happened
Ferron decoded percent-encoded path separators only in the filesystem lookup. A location block protecting a path prefix did not match the encoded form. The static-file pipeline then decoded the path and served the file from the fallback document root.

Path form: /private%2Fsecret does not match location /private in the routing view, but the static-file pipeline decodes %2F (and %5C) and serves /private/secret.

## Relevance to nauth
nauth answers 400 for a path with an encoded slash or backslash, encoded once or twice (`%2f`, `%5c`, `%252f`), and for a raw backslash (`path::check`). A segment boundary is therefore the same for nauth and for an upstream that decodes once or twice, and `site.access` on the `access-rules` branch (pull request 34) never sees such a path. Checked: `/account%2fx`, `/account%5cx`, `/public%2f..%2fadmin` and `/account\x` are refused. An application that needs `%2F` inside a segment cannot be put behind nauth. Open: three levels of encoding (`%25252f`) pass the check and are forwarded as sent.

## References
- https://github.com/ferronweb/ferron/security/advisories/GHSA-65v2-g5fc-7r73
