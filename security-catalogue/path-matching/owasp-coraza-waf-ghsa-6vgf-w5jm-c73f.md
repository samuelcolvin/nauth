---
id: GHSA-6vgf-w5jm-c73f
project: OWASP Coraza WAF
category: path-matching
published: 2026-12-16
severity: medium
cvss: 5.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N
affected: github.com/corazawaf/coraza/v3 >= 3.8.0, <= 3.8.1
fixed: "3.8.2"
class: normalizePathWin transformation error
relevance: medium
summary: "Coraza's t:normalizePathWin removed the .. from a drive-relative path, so traversal rules using it did not match."
---

# GHSA-6vgf-w5jm-c73f: NormalizePathWin transformation error in OWASP Coraza WAF

## What happened
The transformation strips trailing dots from path segments before it resolves parent references. A drive letter followed by .. therefore becomes an absolute path on that drive with no ../ left. A rule that uses the transformation to detect traversal does not match, and the backend receives the traversal.

Path form: A drive-relative path that starts with a drive letter followed by .. loses the parent reference, because trailing dots are removed from segments before parent references are resolved.

## Relevance to nauth
nauth models two Windows readings in `auth:` entries of `site.access` (the `access-rules` branch (pull request 34)): letter case, and dots and spaces at the end of a segment. It does not model 8.3 short names, alternate data streams, or `<`, `>` and `"` as wildcards. Checked: `/account::$DATA/x` and `/account~1/x` are open under `auth:/account/*` followed by `open:/*`. A backslash, raw or encoded, gets a 400. With IIS or a Windows file server behind nauth, list what is open and leave the rest to the default.

## References
- https://github.com/corazawaf/coraza/security/advisories/GHSA-6vgf-w5jm-c73f
