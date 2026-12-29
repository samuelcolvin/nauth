---
id: GHSA-2x4j-r638-wxff
project: FrankenPHP
category: path-matching
published: 2026-11-05
severity: medium
cvss: 6.5 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:H/A:N
affected: github.com/dunglas/frankenphp <= 1.13.4
fixed: "1.13.5"
class: dot segments after script name
relevance: medium
summary: "FrankenPHP split the raw path at the first .php while Caddy matchers resolved dot segments, so path rules on PHP scripts were bypassed."
---

# GHSA-2x4j-r638-wxff: Dot segments after script name in FrankenPHP

## What happened
Caddy's matchers resolve . and .. segments before matching. FrankenPHP split the unresolved request path at the first .php segment. A request that normalizes to an unprotected path still runs the protected script, with the method, query string and body chosen by the client.

Path form: /admin/tool.php/../../missing.php is /missing.php for a Caddy path /admin/ rule, but FrankenPHP splits the raw path at the first .php segment and runs admin/tool.php.

## Relevance to nauth
nauth answers 400 for a path with a `.` or `..` segment, plain, percent-encoded once (`%2e`) or twice (`%252e`, `%25%32%65`), and for a segment whose leading dots are followed by anything but a letter, a digit or one of `._-~` (`..;x`, `..%20`, `..%23`). `path::check` does this in `server::route` before `site.access` is read, and the path that passed is forwarded unchanged, so the upstream gets no dot segment to resolve. Checked on the `access-rules` branch (pull request 34): each of these forms under `open:/public/*`, and under `auth:/account/*` followed by `open:/*`, is refused. Open: an upstream that decodes three times reads `/public/%25252e%25252e/admin` as a dot segment, and nauth forwards it. `known-security-issues.md` lists that.

## References
- https://github.com/php/frankenphp/security/advisories/GHSA-2x4j-r638-wxff
