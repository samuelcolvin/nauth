---
id: GHSA-8m4q-mprv-2j9v
project: FrankenPHP
category: path-matching
published: 2026-12-17
severity: medium
cvss: 6.5 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:H/A:N
affected: github.com/dunglas/frankenphp <= 1.14.1
fixed: "1.14.2"
class: rewrite hides escaped path from matcher check
relevance: medium
summary: "FrankenPHP's default try_files rewrite hid escaped paths from its check, so encoded ..%2f sequences ran scripts a % path rule should block."
---

# GHSA-8m4q-mprv-2j9v: Rewrite hides escaped path from matcher check in FrankenPHP

## What happened
php_server rewrites the request with try_files before PHP runs. The check that enforces path patterns containing % then no longer sees the escaped path. A path with encoded slashes and dot segments matches the allow rule in its escaped form and runs another script under the document root.

Path form: /public/tool.php%2f..%2f..%2fadmin%2ftool.php passes an allow rule such as path /public/%, and the default try_files rewrite hides the escaped path from the check that keeps % path rules in force.

## Relevance to nauth
nauth answers 400 for a path with an encoded slash or backslash, encoded once or twice (`%2f`, `%5c`, `%252f`), and for a raw backslash (`path::check`). A segment boundary is therefore the same for nauth and for an upstream that decodes once or twice, and `site.access` on the `access-rules` branch (pull request 34) never sees such a path. Checked: `/account%2fx`, `/account%5cx`, `/public%2f..%2fadmin` and `/account\x` are refused. An application that needs `%2F` inside a segment cannot be put behind nauth. Open: three levels of encoding (`%25252f`) pass the check and are forwarded as sent.

## References
- https://github.com/php/frankenphp/security/advisories/GHSA-8m4q-mprv-2j9v
