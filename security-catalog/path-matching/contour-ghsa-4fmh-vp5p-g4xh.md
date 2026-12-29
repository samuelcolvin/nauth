---
id: GHSA-4fmh-vp5p-g4xh
project: Contour
category: path-matching
published: 2026-12-20
severity: high
cvss: 7.4 CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:L
affected: github.com/projectcontour/contour >= 1.26.0, <= 1.33.8
fixed: "1.34.0"
class: regex condition escapes delegated prefix
relevance: low
summary: "Contour let an included HTTPProxy use a regex to match paths that merely start with its delegated prefix, taking other routes' requests."
---

# GHSA-4fmh-vp5p-g4xh: Regex condition escapes delegated prefix in Contour

## What happened
The fix for GHSA-g6qh-g3pq-5cpm was incomplete. The regex for a child route is built by joining the root prefix with the child's regex. A child can still match paths outside its prefix that begin with the same string, and receive requests meant for other routes in the virtual host.

Path form: A child HTTPProxy regex condition, combined with the root prefix, matches paths that start with the same string as the prefix but lie outside it.

## Relevance to nauth
`site.access` (the `access-rules` branch (pull request 34)) has no regular expressions and no globs. An entry is an exact path, or a path with one `*` at its end, and it is compared from the start of the request path. A `*` anywhere else is refused at start, and so is an entry that an earlier one makes unreachable. So there is no anchor to leave out, no metacharacter to escape, and no substring match.

## References
- https://github.com/projectcontour/contour/security/advisories/GHSA-4fmh-vp5p-g4xh
