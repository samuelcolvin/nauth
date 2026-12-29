---
id: GHSA-xr43-mq36-98xj
project: Logto
category: identity-proxy
published: 2026-12-07
severity: medium
cvss: 5.9
affected: ">= 0.3.9, <= 0.3.11"
fixed: "0.3.12"
class: path traversal
relevance: low
summary: "@logto/tunnel followed symlinks inside the experience directory, letting requests read files outside it."
---

# GHSA-xr43-mq36-98xj: Path traversal vulnerability in @logto/tunnel

## What happened
After the earlier traversal fix, the tunnel checked containment lexically but then opened the file with symlinks followed. A request through a directory symlink under the static root that pointed outside it passed the check and returned outside files. The fix resolves the real path before serving.

## Relevance to nauth
nauth does not serve files from disk by request path. The directory backend in src/store.rs addresses objects by internal ids, not client paths. Low relevance.

## References
- https://github.com/logto-io/logto/security/advisories/GHSA-xr43-mq36-98xj
