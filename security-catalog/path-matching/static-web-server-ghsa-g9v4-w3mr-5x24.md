---
id: GHSA-g9v4-w3mr-5x24
project: static-web-server
category: path-matching
published: 2026-12-16
severity: medium
cvss: 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N
affected: static-web-server >= 2.10.0, <= 2.44.3; static-web-server >= 3.0.0-beta.1, <= 3.0.0-beta.4
fixed: 2.44.4; 3.0.0-beta.5
class: rule matched on raw path, file served from normalized path
relevance: medium
summary: "static-web-server matched redirect and rewrite rules on the raw path, so equivalent path forms skipped the rule and got the file."
---

# GHSA-g9v4-w3mr-5x24: Rule matched on raw path, file served from normalised path in static-web-server

## What happened
Redirect and rewrite sources are matched against the request path as sent. File resolution uses the decoded, normalized path. A rule that keeps clients away from a file is bypassed with a dot segment, doubled slash, percent-encoded character, encoded slash or trailing slash.

Path form: /admin/./secret.txt, //admin/secret.txt, /admin/%73ecret.txt, /admin%2Fsecret.txt or /admin/secret.txt/ skips a redirect or rewrite rule for /admin/secret.txt.

## Relevance to nauth
nauth answers 400 for a path with a `.` or `..` segment, plain, percent-encoded once (`%2e`) or twice (`%252e`, `%25%32%65`), and for a segment whose leading dots are followed by anything but a letter, a digit or one of `._-~` (`..;x`, `..%20`, `..%23`). `path::check` does this in `server::route` before `site.access` is read, and the path that passed is forwarded unchanged, so the upstream gets no dot segment to resolve. Checked on the `access-rules` branch (pull request 34): each of these forms under `open:/public/*`, and under `auth:/account/*` followed by `open:/*`, is refused. Open: an upstream that decodes three times reads `/public/%25252e%25252e/admin` as a dot segment, and nauth forwards it. `known-security-issues.md` lists that.

## References
- https://github.com/static-web-server/static-web-server/security/advisories/GHSA-g9v4-w3mr-5x24
