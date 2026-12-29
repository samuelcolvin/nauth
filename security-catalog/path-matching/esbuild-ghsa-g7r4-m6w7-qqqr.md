---
id: GHSA-g7r4-m6w7-qqqr
project: esbuild (development server)
category: path-matching
published: 2026-06-12
severity: low
cvss: 2.5 (CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N)
affected: esbuild >= 0.27.3, < 0.28.1
fixed: "0.28.1"
class: static file traversal (Windows backslash)
relevance: low
summary: "esbuild dev server on Windows reads files outside servedir through backslash paths."
---

# GHSA-g7r4-m6w7-qqqr: Static file traversal (Windows backslash) in esbuild (development server)

## What happened
The development server sanitizes the request path with the POSIX-style path.Clean. On Windows a backslash is also a separator. Requests using backslashes pass the containment logic and read arbitrary files.

Path form: The serve path is cleaned with path.Clean, which only understands forward slashes, so backslash sequences escape servedir on Windows.

## Relevance to nauth
nauth serves no file from a path that the request chooses. `paths.static` answers two fixed names from memory, `nauth.css` and the favicon (`pages::static_file`), and the templates in `pages.dir` are read by name at start, so there is no root to escape. The class matters for the application behind nauth: an `open:` prefix of `site.access` opens whatever the application's file handler serves under it. nauth answers 400 for the dot segments, encoded separators and backslashes these escapes use (`path::check`), and does not model a symbolic link or a Windows short name.

## References
- https://github.com/advisories/GHSA-g7r4-m6w7-qqqr
