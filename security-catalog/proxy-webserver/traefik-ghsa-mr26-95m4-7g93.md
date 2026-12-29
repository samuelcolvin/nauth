---
id: GHSA-mr26-95m4-7g93
project: traefik
category: proxy-webserver
published: 2026-12-09
severity: high
cvss: 8.7
affected: v3 >= v3.7.0, <= v3.7.20; v3 >= v3.8.0-rc.1, <= v3.8.0
fixed: v3.7.21, v3.8.1
class: sandbox escape (symlink following)
relevance: low
summary: "WASM plugin mounts follow host symlinks, giving a plugin read/write access to the host filesystem and environment"
---

# GHSA-mr26-95m4-7g93: WASM plugin mounts follow symbolic links and give the guest access to the host filesystem

## What happened
Directories handed to a WASM plugin through settings.mounts were resolved with a resolver that followed host symbolic links. A plugin could create or reuse a symlink pointing outside its mount and read or write any file the Traefik process could reach, read the process environment, and write dynamic configuration to redirect traffic. Exploitation requires controlling an installed plugin that has at least one mount. Patched versions resolve guest paths beneath the mount and refuse symlink creation.

## Relevance to nauth
nauth has no plugin or WASM runtime; no analogue.

## References
- https://github.com/traefik/traefik/security/advisories/GHSA-mr26-95m4-7g93
- https://github.com/advisories/GHSA-mr26-95m4-7g93
- https://github.com/traefik/traefik/releases/tag/v3.7.21
- https://github.com/traefik/traefik/releases/tag/v3.8.1
