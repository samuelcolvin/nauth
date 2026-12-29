---
id: GHSA-3p34-w4f6-5xh2
project: better-helperjs
category: path-matching
published: 2026-06-26
severity: high
cvss: 7.5 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)
affected: better-helperjs <= 3.0.5
fixed: "3.0.6"
class: static file prefix escape
relevance: low
summary: "better-helperjs production static server reads files in sibling directories sharing the root prefix."
---

# GHSA-3p34-w4f6-5xh2: Static file prefix escape in better-helperjs

## What happened
The custom static file server used in production validates the request path with a prefix comparison. A directory next to the root whose name starts the same way satisfies it. Affects versions up to 3.0.5.

Path form: safeStaticPath() checks the resolved path against the static root by string prefix, so adjacent directories sharing the prefix pass.

## Relevance to nauth
nauth serves no file from a path that the request chooses. `paths.static` answers two fixed names from memory, `nauth.css` and the favicon (`pages::static_file`), and the templates in `pages.dir` are read by name at start, so there is no root to escape. The class matters for the application behind nauth: an `open:` prefix of `site.access` opens whatever the application's file handler serves under it. nauth answers 400 for the dot segments, encoded separators and backslashes these escapes use (`path::check`), and does not model a symbolic link or a Windows short name.

## References
- https://github.com/advisories/GHSA-3p34-w4f6-5xh2
