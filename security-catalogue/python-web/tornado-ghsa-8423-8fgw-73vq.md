---
id: GHSA-8423-8fgw-73vq
project: tornado
category: python-web
published: 2026-09-01
severity: medium
cvss: 6.9
affected: "<= 6.5.7"
fixed: "6.5.8"
class: DoS (memory amplification)
relevance: medium
summary: "tornado: multipart split() creates huge temp list before max_parts check -> memory amplification DoS (httputil.py:34)"
---

# GHSA-8423-8fgw-73vq: tornado: multipart split() creates huge temp list before max_parts check -> memory amplification DoS (httputil.py:34)

## What happened
parse_multipart_form_data split the whole body on the boundary before checking max_parts, so a small body with very many parts produced a huge temporary list.

## Relevance to nauth
nauth forwards request bodies to the upstream without a size cap of its own (the limits in src/config.rs cover header bytes, concurrency and timeouts), so it does not shield an upstream from this; only authenticated users reach non-public paths, which narrows who can trigger it.

## References
- https://github.com/advisories/GHSA-8423-8fgw-73vq
- https://github.com/tornadoweb/tornado/security/advisories/GHSA-8423-8fgw-73vq
- https://github.com/tornadoweb/tornado/pull/3704
- https://github.com/tornadoweb/tornado/commit/de85b3f87446e323e881bbaa3d5a74f4b76e5f05
- https://gist.github.com/afldl/649861f25d39b53b7edbe0298e171617
- https://github.com/tornadoweb/tornado/releases/tag/v6.5.8
