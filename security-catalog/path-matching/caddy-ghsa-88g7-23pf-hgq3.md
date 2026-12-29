---
id: GHSA-88g7-23pf-hgq3
project: Caddy
category: path-matching
published: 2026-12-24
severity: medium
cvss: unknown
affected: github.com/caddyserver/caddy/v2 >= 2.6.0, <= 2.11.4
fixed: "2.11.5"
class: exact escaped path matcher treated as prefix
relevance: low
summary: "Caddy's escaped path matcher treated an exact pattern as a prefix for longer paths, selecting a public handle and skipping basic_auth."
---

# GHSA-88g7-23pf-hgq3: Exact escaped path matcher treated as prefix in Caddy

## What happened
In Caddy 2.11.4 the escaped path matcher overmatches when the request path is longer than an exact pattern. In a Caddyfile that sends the exact path to a public handle and everything else to a basic_auth fallback, an unauthenticated client picks the public handle with one request.

Path form: A request path longer than an exact pattern in the escaped path matcher (a pattern containing %) is matched as if the pattern were a prefix.

## Relevance to nauth
`site.access` (the `access-rules` branch (pull request 34)) has no regular expressions and no globs. An entry is an exact path, or a path with one `*` at its end, and it is compared from the start of the request path. A `*` anywhere else is refused at start, and so is an entry that an earlier one makes unreachable. So there is no anchor to leave out, no metacharacter to escape, and no substring match.

## References
- https://github.com/caddyserver/caddy/security/advisories/GHSA-88g7-23pf-hgq3
