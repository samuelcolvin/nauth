---
id: GHSA-jmf7-m387-vqrx
project: OWASP Coraza WAF
category: path-matching
published: 2026-12-16
severity: medium
cvss: 5.8 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N
affected: github.com/corazawaf/coraza/v3 >= 3.0.0, <= 3.8.1
fixed: "3.8.2"
class: normalizePath transformation error
relevance: medium
summary: "Coraza's t:normalizePath dropped the trailing slash after a final dot segment, so prefix rules on a directory with its slash missed."
---

# GHSA-jmf7-m387-vqrx: NormalizePath transformation error in OWASP Coraza WAF

## What happened
RFC 3986 removes a final dot segment and keeps the slash before it. Coraza's normalisePath also drops that slash. A client sends a path ending in a dot segment, and a rule that prefix-matches a directory with its trailing slash does not match.

Path form: A path that ends in a . or .. segment loses the slash in front of that segment in t:normalizePath, where RFC 3986 keeps it.

## Relevance to nauth
nauth answers 400 for a path with a `.` or `..` segment, plain, percent-encoded once (`%2e`) or twice (`%252e`, `%25%32%65`), and for a segment whose leading dots are followed by anything but a letter, a digit or one of `._-~` (`..;x`, `..%20`, `..%23`). `path::check` does this in `server::route` before `site.access` is read, and the path that passed is forwarded unchanged, so the upstream gets no dot segment to resolve. Checked on the `access-rules` branch (pull request 34): each of these forms under `open:/public/*`, and under `auth:/account/*` followed by `open:/*`, is refused. Open: an upstream that decodes three times reads `/public/%25252e%25252e/admin` as a dot segment, and nauth forwards it. `known-security-issues.md` lists that.

## References
- https://github.com/corazawaf/coraza/security/advisories/GHSA-jmf7-m387-vqrx
