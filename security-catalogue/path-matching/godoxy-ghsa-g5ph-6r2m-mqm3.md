---
id: GHSA-g5ph-6r2m-mqm3
project: GoDoxy
category: path-matching
published: 2026-12-27
severity: high
cvss: 8.2 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N
affected: github.com/yusing/godoxy >= 0.20.0, <= 0.36.0
fixed: "0.36.1"
class: opaque request target
relevance: medium
summary: "GoDoxy evaluated path rules on a different path than the upstream received for opaque HTTP request targets."
---

# GHSA-g5ph-6r2m-mqm3: Opaque request target in GoDoxy

## What happened
When a request uses an opaque request target, the path GoDoxy checks is not the path sent upstream. On routes protected by path rules or path-based middleware exemptions this can allow unauthenticated access. Authentication applied to a whole route is not affected.

Path form: An opaque HTTP request target makes GoDoxy evaluate a different path from the one the upstream receives.

## Relevance to nauth
hyper parses the request target, and nauth takes the path from the parsed URI and forwards only the path and query, in origin form. Checked on a running nauth on the `access-rules` branch (pull request 34): `GET x:account`, `GET account/x` and `GET *` get a 400; `GET http://other.example/x` and `GET file://x?/y` get a 400 for the host; `GET http://<site>/account/x` is decided as `/account/x` and gets a 401; `GET //account/x` gets a 400 for the empty segment; CONNECT gets a 405. `odd_request_targets_refused` in `tests/proxy.rs` holds most of these.

## References
- https://github.com/yusing/godoxy/security/advisories/GHSA-g5ph-6r2m-mqm3
