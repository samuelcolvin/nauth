---
id: GHSA-mx2h-372h-vvhr
project: OWASP Coraza WAF
category: path-matching
published: 2026-12-16
severity: medium
cvss: 5.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N
affected: github.com/corazawaf/coraza/v3 >= 3.3.1, <= 3.8.1
fixed: "3.8.2"
class: path parameter cut at encoded question mark
relevance: high
summary: "Coraza's @restpath cut a path parameter at a decoded %3F, hiding the rest of the segment from rules while the app received all of it."
---

# GHSA-mx2h-372h-vvhr: Path parameter cut at encoded question mark in OWASP Coraza WAF

## What happened
@restpath uses one pattern for every target, and that pattern ends a placeholder at a question mark. REQUEST_FILENAME holds the decoded path, so %3F ends the captured value early. Go's ServeMux still delivers the whole segment to the application, so rules on ARGS_PATH inspect less than the app uses.

Path form: A %3F in a path segment becomes ? in REQUEST_FILENAME, and @restpath ends its placeholder there, so ARGS_PATH holds only the part before it.

## Relevance to nauth
An `auth:` entry of `site.access` (the `access-rules` branch (pull request 34)) tries both readings of an encoded `?` or `#`: the path ended there, as an upstream that decodes and parses again reads it, and the path whole, as one that keeps the character as text or drops it with `;params`. `auth:/account/*` covers `/account%3Fx/y` and `/account%23`. An `open:` entry matches neither: `/healthz%3Fx` is not open under `open:/healthz`. `path::check` refuses `..%23` and `..%3F`. hyper drops a raw `#` from the request target, and the path nauth checked is the one it forwards. Checking this class found one bypass, fixed in commit dcd716f: `/a;%3F/b/x` was open under `auth:/a/b/*` followed by `open:/*`, because only the first reading was tried.

## References
- https://github.com/corazawaf/coraza/security/advisories/GHSA-mx2h-372h-vvhr
