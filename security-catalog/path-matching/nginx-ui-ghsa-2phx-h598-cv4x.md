---
id: GHSA-2phx-h598-cv4x
project: Nginx UI (cluster proxy)
category: path-matching
published: 2026-12-01
severity: medium
cvss: 6.6 CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H
affected: github.com/0xJacky/Nginx-UI >= 2.9.0, < 3.0.2
fixed: ">= 3.0.2"
class: non-canonical path forwarded to child node
relevance: medium
summary: "Nginx UI's cluster proxy authorised by the matched route but forwarded non-canonical paths that a child node could read as another route."
---

# GHSA-2phx-h598-cv4x: Non-canonical path forwarded to child node in Nginx UI (cluster proxy)

## What happened
The cluster proxy authorises a forwarded request by the route it matched on the controller. It did not check that the child node would read the forwarded path as the same route. Behind a normalising reverse proxy, a legacy-authenticated child node resolves the dot segments to a different endpoint, bypassing controller-side checks.

Path form: Dot segments and their percent-encoded forms in the remainder of wildcard routes such as /api/plugins/:id/http/*path are forwarded to the child node as they are.

## Relevance to nauth
nauth answers 400 for a path with a `.` or `..` segment, plain, percent-encoded once (`%2e`) or twice (`%252e`, `%25%32%65`), and for a segment whose leading dots are followed by anything but a letter, a digit or one of `._-~` (`..;x`, `..%20`, `..%23`). `path::check` does this in `server::route` before `site.access` is read, and the path that passed is forwarded unchanged, so the upstream gets no dot segment to resolve. Checked on the `access-rules` branch (pull request 34): each of these forms under `open:/public/*`, and under `auth:/account/*` followed by `open:/*`, is refused. Open: an upstream that decodes three times reads `/public/%25252e%25252e/admin` as a dot segment, and nauth forwards it. `known-security-issues.md` lists that.

## References
- https://github.com/0xJacky/nginx-ui/security/advisories/GHSA-2phx-h598-cv4x
