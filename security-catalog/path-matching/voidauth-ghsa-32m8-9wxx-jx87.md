---
id: GHSA-32m8-9wxx-jx87
project: VoidAuth (ProxyAuth with NGINX)
category: path-matching
published: 2026-12-15
severity: high
cvss: unknown
affected: voidauth <= 1.19.3
fixed: ">= 1.19.4"
class: doubled slash before dot-dot segment
relevance: medium
summary: "VoidAuth and NGINX resolved /auth//../admin differently, letting an unauthenticated visitor reach the protected application."
---

# GHSA-32m8-9wxx-jx87: Doubled slash before dot-dot segment in VoidAuth (ProxyAuth with NGINX)

## What happened
With the documented NGINX ProxyAuth recipe, NGINX merges the doubled slash before resolving the dot segment and selects the protected application. VoidAuth resolves the same raw path to its own /auth/ area and allows it. The fix refuses a doubled slash in the raw path.

Path form: /auth//../admin: NGINX merges the doubled slash and routes to the protected application, while VoidAuth reads the path as /auth/admin and answers 200.

## Relevance to nauth
nauth answers 400 for a path with a `.` or `..` segment, plain, percent-encoded once (`%2e`) or twice (`%252e`, `%25%32%65`), and for a segment whose leading dots are followed by anything but a letter, a digit or one of `._-~` (`..;x`, `..%20`, `..%23`). `path::check` does this in `server::route` before `site.access` is read, and the path that passed is forwarded unchanged, so the upstream gets no dot segment to resolve. Checked on the `access-rules` branch (pull request 34): each of these forms under `open:/public/*`, and under `auth:/account/*` followed by `open:/*`, is refused. Open: an upstream that decodes three times reads `/public/%25252e%25252e/admin` as a dot segment, and nauth forwards it. `known-security-issues.md` lists that.

## References
- https://github.com/voidauth/voidauth/security/advisories/GHSA-32m8-9wxx-jx87
