---
id: GHSA-wqvh-58pc-qfx4
project: FrankenPHP
category: path-matching
published: 2026-12-17
severity: medium
cvss: 4.8 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N
affected: github.com/dunglas/frankenphp <= 1.14.1
fixed: "1.14.2"
class: raw request URI with query used for entry selection
relevance: medium
summary: "FrankenPHP passed the raw request URI with its query to webPhar apps, letting the query pick an entry behind a Caddy path rule."
---

# GHSA-wqvh-58pc-qfx4: Raw request URI with query used for entry selection in FrankenPHP

## What happened
On sites that serve a Phar::webPhar() application, the query string can choose the archive entry that runs. A Caddy path rule on an inner entry does not see that choice. A client can also read the source of an entry with a known name by appending a query string. Version 1.14.2 rejects decoded script paths that contain a question mark.

Path form: A query string in the raw request_uri selects which Phar::webPhar() archive entry runs, getting past a Caddy path rule on an inner entry.

## Relevance to nauth
nauth matches `site.access` against the path of the request only, never the query: `/open?x=/../account/x` is decided as `/open`, and `/account/x?/account/public/` needs a credential. An entry with a `?` or `#` is refused at start. The `auth` parameter is the only part of the query nauth reads on a proxied request, and it is removed before forwarding. Checked on a running nauth on the `access-rules` branch (pull request 34). Open: an upstream that takes its route from a query parameter (`?rest_route=`, `service=`) gives a private page a second address. With `open:/*` last that address is open, which `known-security-issues.md` says of any second address.

## References
- https://github.com/php/frankenphp/security/advisories/GHSA-wqvh-58pc-qfx4
