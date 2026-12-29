---
id: GHSA-r8gj-8pmq-7c8v
project: OWASP Coraza WAF
category: path-matching
published: 2026-12-16
severity: medium
cvss: 5.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N
affected: github.com/corazawaf/coraza/v3 >= 3.8.0, <= 3.8.1
fixed: "3.8.2"
class: normalizePathWin transformation error
relevance: medium
summary: "Coraza's t:normalizePathWin dropped a leading blank and slash, so rules matching a slash-delimited part of the path missed."
---

# GHSA-r8gj-8pmq-7c8v: NormalizePathWin transformation error in OWASP Coraza WAF

## What happened
The transformation is documented as normalizePath after backslashes become slashes. For a path that begins with a blank, the output loses the blank and the first slash. A rule that normalizes with it and matches on a slash-delimited part does not match.

Path form: A value that starts with a blank before the first slash loses both the blank and the leading slash in t:normalizePathWin.

## Relevance to nauth
nauth never rewrites a path. `path::check` accepts the path as it is or answers 400, `site.access` (the `access-rules` branch (pull request 34)) is matched on that same string, and that string is forwarded. There is no prefix to strip, no base path and no rewrite step, so nauth has no second form of the path to check. What is left is the upstream reading the forwarded path differently. The `auth:` matcher allows for letter case, percent-encoding, `;params`, an encoded `?` or `#`, and spaces and dots at the end of a segment, and `known-security-issues.md` lists what it does not allow for.

## References
- https://github.com/corazawaf/coraza/security/advisories/GHSA-r8gj-8pmq-7c8v
