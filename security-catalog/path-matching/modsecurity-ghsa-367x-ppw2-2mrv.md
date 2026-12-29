---
id: GHSA-367x-ppw2-2mrv
project: ModSecurity (v2 and libmodsecurity3)
category: path-matching
published: 2026-12-14
severity: medium
cvss: 5.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N
affected: owasp-modsecurity/ModSecurity <= 2.9.15; owasp-modsecurity/ModSecurity <= 3.0.17
fixed: 2.9.16; 3.0.18
class: normalizePath transformation error
relevance: medium
summary: "ModSecurity's normalizePath transformations dropped path segments that only end in \"..\", so rules saw a different path from the backend."
---

# GHSA-367x-ppw2-2mrv: NormalizePath transformation error in ModSecurity (v2 and libmodsecurity3)

## What happened
The path transformations treat a segment that ends in two dots as if it were the .. segment. They remove it and its parent from the value. Rules that use the transformation then inspect a path that differs from the one the backend receives, which allows rule bypass.

Path form: A path segment that merely ends in ".." is treated by t:normalizePath and t:normalizePathWin as a parent reference and dropped.

## Relevance to nauth
nauth answers 400 for a path with a `.` or `..` segment, plain, percent-encoded once (`%2e`) or twice (`%252e`, `%25%32%65`), and for a segment whose leading dots are followed by anything but a letter, a digit or one of `._-~` (`..;x`, `..%20`, `..%23`). `path::check` does this in `server::route` before `site.access` is read, and the path that passed is forwarded unchanged, so the upstream gets no dot segment to resolve. Checked on the `access-rules` branch (pull request 34): each of these forms under `open:/public/*`, and under `auth:/account/*` followed by `open:/*`, is refused. Open: an upstream that decodes three times reads `/public/%25252e%25252e/admin` as a dot segment, and nauth forwards it. `known-security-issues.md` lists that.

## References
- https://github.com/owasp-modsecurity/ModSecurity/security/advisories/GHSA-367x-ppw2-2mrv
