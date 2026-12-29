---
id: GHSA-g6qh-g3pq-5cpm
project: Contour
category: path-matching
published: 2026-10-31
severity: high
cvss: 7.4 CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:L
affected: ">= v1.26.0"
fixed: v1.33.8
class: regex condition escapes delegated prefix
relevance: low
summary: "Contour let an included HTTPProxy use a regex condition to match paths outside the prefix delegated to it."
---

# GHSA-g6qh-g3pq-5cpm: Regex condition escapes delegated prefix in Contour

## What happened
A root HTTPProxy delegates a path prefix to a child HTTPProxy. The child route's regex is built by combining the root prefix with the child's regex condition. The child can craft the regex to match paths outside the prefix and receive requests meant for other routes in the same virtual host.

Path form: A child HTTPProxy regex condition is concatenated with the root's delegated prefix, and the child can write a regex that matches paths outside that prefix.

## Relevance to nauth
`site.access` (the `access-rules` branch (pull request 34)) has no regular expressions and no globs. An entry is an exact path, or a path with one `*` at its end, and it is compared from the start of the request path. A `*` anywhere else is refused at start, and so is an entry that an earlier one makes unreachable. So there is no anchor to leave out, no metacharacter to escape, and no substring match.

## References
- https://github.com/projectcontour/contour/security/advisories/GHSA-g6qh-g3pq-5cpm
