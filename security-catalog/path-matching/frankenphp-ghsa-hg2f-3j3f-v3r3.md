---
id: GHSA-hg2f-3j3f-v3r3
project: FrankenPHP
category: path-matching
published: 2026-12-03
severity: medium
cvss: 4.8 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N
affected: github.com/dunglas/frankenphp >= 1.12.3, <= 1.14.0
fixed: "1.14.1"
class: PATH_INFO taken after non-existent script segment
relevance: high
summary: "A FrankenPHP worker with a match rule took PATH_INFO after any .php segment, so /x.php/admin bypassed Caddy path rules."
---

# GHSA-hg2f-3j3f-v3r3: PATH_INFO taken after non-existent script segment in FrankenPHP

## What happened
With a worker that has a match rule and a script inside the document root, the path is split at any .php segment. A Caddy path rule protecting /admin does not cover /x.php/admin. The worker receives the request, and an application that routes on PATH_INFO or PHP_SELF serves the protected route.

Path form: GET /x.php/admin, where x.php does not exist, is not covered by a rule on /admin or /index.php/admin but reaches the matched worker with PATH_INFO=/admin.

## Relevance to nauth
This is the gap nauth has when `open:/*` is the last entry of `site.access` (the `access-rules` branch (pull request 34)). `auth:/account/*` covers `/account` and what is under it. It does not cover a second address that the application gives the same page: an extension (`/account.json`), a script name in front (`/index.php/account/x`), a framework's data route (`/_next/data/<build>/account.json`), or a view name appended to an open path. Checked: `/account.json` and `/_next/data/b/account.json` are open under `auth:/account/*` followed by `open:/*`. `auth:/account*` covers the first. The README and `known-security-issues.md` say to list what is open and leave the rest to the default, which has no such gap. With only `open:` entries, an exact one does not open a longer path: `/healthz/x` needs a credential.

## References
- https://github.com/php/frankenphp/security/advisories/GHSA-hg2f-3j3f-v3r3
