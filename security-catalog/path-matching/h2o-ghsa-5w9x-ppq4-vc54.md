---
id: GHSA-5w9x-ppq4-vc54
project: h2o
category: path-matching
published: 2026-12-08
severity: high
cvss: 7.5 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
affected: h2o commits up to 5015be3
fixed: commits c1ea403 and above
class: route on normalised path, forward raw path
relevance: medium
summary: "h2o routed on the normalised path but built the upstream path from the raw one, so dot segments escaped the configured upstream prefix."
---

# GHSA-5w9x-ppq4-vc54: Route on normalised path, forward raw path in h2o

## What happened
When a reverse proxy URL has a path prefix, h2o appends the raw request path to it. Routing used the normalised path. Dot segments can make the constructed path normalise outside the configured prefix at the backend, so an unauthenticated client reaches backend paths the proxy was not meant to expose.

Path form: Dot segments, including percent-encoded forms, in a request to a proxy handler with a non-root upstream path prefix: h2o routes on the normalised path but builds the upstream path from the raw one.

## Relevance to nauth
nauth answers 400 for a path with a `.` or `..` segment, plain, percent-encoded once (`%2e`) or twice (`%252e`, `%25%32%65`), and for a segment whose leading dots are followed by anything but a letter, a digit or one of `._-~` (`..;x`, `..%20`, `..%23`). `path::check` does this in `server::route` before `site.access` is read, and the path that passed is forwarded unchanged, so the upstream gets no dot segment to resolve. Checked on the `access-rules` branch (pull request 34): each of these forms under `open:/public/*`, and under `auth:/account/*` followed by `open:/*`, is refused. Open: an upstream that decodes three times reads `/public/%25252e%25252e/admin` as a dot segment, and nauth forwards it. `known-security-issues.md` lists that.

## References
- https://github.com/h2o/h2o/security/advisories/GHSA-5w9x-ppq4-vc54
