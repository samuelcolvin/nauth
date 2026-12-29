---
id: GHSA-c2m8-h5v5-343r
project: tornado
category: python-web
published: 2026-09-30
severity: high
cvss: 8.2
affected: "<= 6.5.8"
fixed: "6.5.9"
class: path traversal (symlinks)
relevance: low
summary: "Tornado: StaticFileHandler follows symlinks outside static root (path traversal)"
---

# GHSA-c2m8-h5v5-343r: Tornado: StaticFileHandler follows symlinks outside static root (path traversal)

## What happened
StaticFileHandler followed symbolic links inside the static root that pointed outside it, letting unauthenticated users read arbitrary files when the static directory contains attacker-influenced symlinks.

## Relevance to nauth
Filesystem-level issue in the upstream; nauth's path normalisation does not help since the request path is clean. nauth does not serve files.

## References
- https://github.com/advisories/GHSA-c2m8-h5v5-343r
- https://github.com/tornadoweb/tornado/security/advisories/GHSA-c2m8-h5v5-343r
- https://github.com/tornadoweb/tornado/pull/3719
- https://github.com/tornadoweb/tornado/commit/437ab5f76565403b3403438d2e555d11f8128d32
- https://github.com/tornadoweb/tornado/commit/f9f50b8bab265a2abf9f2415a3d2da6264a5450b
- https://github.com/tornadoweb/tornado/releases/tag/v6.5.9
