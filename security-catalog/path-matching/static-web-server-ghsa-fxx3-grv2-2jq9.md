---
id: GHSA-fxx3-grv2-2jq9
project: static-web-server
category: path-matching
published: 2026-12-16
severity: medium
cvss: 4.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N
affected: static-web-server >= 2.8.0, <= 2.44.3; static-web-server >= 3.0.0-beta.1, <= 3.0.0-beta.4
fixed: 2.44.4; 3.0.0-beta.5
class: rule matched on raw path, file served from normalized path
relevance: medium
summary: "static-web-server matched custom header rules on the path as sent, so equivalent paths got the file without the rule's headers."
---

# GHSA-fxx3-grv2-2jq9: Rule matched on raw path, file served from normalised path in static-web-server

## What happened
The custom headers step matches each source glob against the raw request path. Files are served from the decoded, normalized path. Equivalent forms of a path, or another URL that serves the same file, skip the rule and its headers.

Path form: //admin/page.html or /%61dmin/page.html is served without the headers of a rule for /admin/, because header sources are matched against the path as sent.

## Relevance to nauth
nauth answers 400 for a path with an empty segment (`//admin`, `/a//b`), so it never matches or forwards one (`path::check`); one slash at the end is allowed. A request target that starts with `//` is refused the same way and is not read as an authority. Checked on the `access-rules` branch (pull request 34): `//account/x`, `/account//x` and `/public//admin` are refused, by the function and by a running nauth. An application whose URLs have empty segments cannot be put behind nauth.

## References
- https://github.com/static-web-server/static-web-server/security/advisories/GHSA-fxx3-grv2-2jq9
